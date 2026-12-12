"""R-306 service-mode agent loop (observer → planner → gatekeeper over IPC).

The loop holds no attestation key, IPC secret, or executor: it observes through
the observer service, asks an element planner for one bound action, and submits
it to the gatekeeper service. It stops on every outcome other than an executed
or dry-run step, and it never retries or resubmits.

Exit codes:
    0  the planner declared ``done``
    1  ``fail``, a refused/failed decision, planner error, or step budget spent
    2  observer unavailable or invalid configuration
    3  outcome unknown — a mutating request was sent and its reply was lost or
       malformed, so it may have executed and must not be resubmitted
"""

from __future__ import annotations

import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from psoperator.common.ipc import IPCError, recv_json, send_json
from psoperator.common.schema import AttestedSnapshot, PerceptionSnapshot
from psoperator.planning.planner import Planner
from psoperator.runtime.actions import ActionKind
from psoperator.runtime.postconditions import Postcondition
from psoperator.services.observer_client import ObserverUnavailable

EXIT_DONE = 0
EXIT_FAILED = 1
EXIT_UNAVAILABLE = 2
EXIT_OUTCOME_UNKNOWN = 3

_CONTINUE_KINDS = frozenset({"executed", "dry-run"})


@dataclass(frozen=True)
class StepSummary:
    step: int
    action: str
    decision: str
    reason: str = ""
    target: str = ""
    detail: str = ""
    before_frame_hash: str = ""
    after_frame_hash: str = ""
    postcondition_result: str = ""

    def line(self) -> str:
        return f"step {self.step}: {self.action} -> {self.decision} ({self.reason})"


def _summarize_action(
    step: int, action: Any, decision: str, reason: str, evidence: dict[str, Any] | None = None
) -> StepSummary:
    detail = action.text or ("+".join(action.keys) if action.keys else "")
    ev = evidence or {}
    return StepSummary(
        step=step,
        action=action.kind.value,
        decision=decision,
        reason=reason,
        target=action.target_element_id or "",
        detail=detail[:120],
        before_frame_hash=str(ev.get("before_frame_hash") or ""),
        after_frame_hash=str(ev.get("after_frame_hash") or ""),
        postcondition_result=str(ev.get("postcondition_result") or ""),
    )


@dataclass
class ServiceLoopResult:
    exit_code: int
    reason: str
    steps: list[StepSummary] = field(default_factory=list)
    outcome_unknown: bool = False


def _send_and_recv(
    host: str, port: int, payload: dict[str, Any], timeout_s: float
) -> dict[str, Any]:
    """Connect first, then send/recv — separating connect failures from lost replies."""
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        sock.settimeout(timeout_s)
        send_json(sock, payload)
        return recv_json(sock)


class ServiceLoop:
    def __init__(
        self,
        observer: Any,
        planner: Planner,
        gatekeeper_host: str = "127.0.0.1",
        gatekeeper_port: int = 8765,
        *,
        ipc_timeout_s: float = 10.0,
        transport: Callable[[str, int, dict[str, Any], float], dict[str, Any]] | None = None,
        postconditions: Sequence[Postcondition] = (),
    ) -> None:
        if not (0 < ipc_timeout_s <= 3600):
            raise ValueError("ipc_timeout_s must be positive and <= 3600")
        self._observer = observer
        self._planner = planner
        self._host = gatekeeper_host
        self._port = gatekeeper_port
        self._timeout_s = ipc_timeout_s
        self._transport = transport if transport is not None else _send_and_recv
        self._postconditions = tuple(postconditions)

    def run(self, goal: str, max_steps: int = 12) -> ServiceLoopResult:
        if max_steps < 1:
            return ServiceLoopResult(EXIT_FAILED, "max_steps must be >= 1")
        history: list[StepSummary] = []
        last_before_hash: str | None = None
        for step in range(1, max_steps + 1):
            try:
                attestation: AttestedSnapshot = self._observer.observe()
            except ObserverUnavailable as exc:
                return ServiceLoopResult(EXIT_UNAVAILABLE, f"observer unavailable: {exc}", history)
            snapshot: PerceptionSnapshot = attestation.snapshot
            try:
                action = self._planner.plan(snapshot, goal, history)
            except Exception as exc:
                return ServiceLoopResult(
                    EXIT_FAILED, f"planner error: {type(exc).__name__}: {exc}", history
                )

            payload = {
                "action": action.to_dict(),
                "attestation": attestation.model_dump(mode="json"),
                "context": {},
            }
            if self._postconditions and action.kind is ActionKind.DONE:
                # Task-level postconditions gate completion, not intermediate steps.
                payload["postconditions"] = [
                    p.model_dump(mode="json") for p in self._postconditions
                ]
                if last_before_hash is not None:
                    payload["before_frame_hash"] = last_before_hash
            last_before_hash = snapshot.frame_hash
            try:
                reply = self._transport(self._host, self._port, payload, self._timeout_s)
            except OSError as exc:
                # Connect/send/recv socket failure after entering the transport:
                # treat as unknown unless the action never mutates the screen.
                if action.kind in (ActionKind.WAIT, ActionKind.DONE, ActionKind.FAIL):
                    return ServiceLoopResult(EXIT_FAILED, f"transport error: {exc}", history)
                return ServiceLoopResult(
                    EXIT_OUTCOME_UNKNOWN,
                    f"outcome unknown: gatekeeper reply lost ({exc})",
                    history,
                    outcome_unknown=True,
                )
            except IPCError as exc:
                return ServiceLoopResult(
                    EXIT_OUTCOME_UNKNOWN,
                    f"outcome unknown: malformed gatekeeper reply ({exc})",
                    history,
                    outcome_unknown=True,
                )

            if reply.get("ok") is not True or not isinstance(reply.get("decision"), dict):
                reason = str(reply.get("error") or "gatekeeper rejected the request")
                history.append(_summarize_action(step, action, "refused", reason))
                return ServiceLoopResult(EXIT_FAILED, reason, history)

            decision = reply["decision"]
            kind = str(decision.get("kind") or "")
            reason = str(decision.get("reason") or "")
            history.append(_summarize_action(step, action, kind, reason, decision))
            if action.kind is ActionKind.DONE and kind == "done":
                if self._postconditions and decision.get("postcondition_result") != "passed":
                    return ServiceLoopResult(
                        EXIT_FAILED, "done without verified postconditions", history
                    )
                return ServiceLoopResult(EXIT_DONE, reason or "done", history)
            if action.kind is ActionKind.FAIL and kind == "failed":
                return ServiceLoopResult(EXIT_FAILED, reason, history)
            if kind == "postcondition-unverified":
                return ServiceLoopResult(
                    EXIT_OUTCOME_UNKNOWN,
                    f"outcome unknown: {reason}",
                    history,
                    outcome_unknown=True,
                )
            if kind not in _CONTINUE_KINDS:
                return ServiceLoopResult(EXIT_FAILED, f"stopped: {kind}: {reason}", history)

        return ServiceLoopResult(
            EXIT_FAILED, f"step budget exhausted after {max_steps} steps", history
        )


__all__ = [
    "EXIT_DONE",
    "EXIT_FAILED",
    "EXIT_OUTCOME_UNKNOWN",
    "EXIT_UNAVAILABLE",
    "ServiceLoop",
    "ServiceLoopResult",
    "StepSummary",
]
