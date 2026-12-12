"""The Gatekeeper: the single choke point between intent and actuation.

Call contract (the ONLY way anything reaches an input device):

    decision = gatekeeper.request_action(action, frame, context)
    # decision.approved -> already executed (or dry-run) and audited
    # otherwise        -> rejected/stale/denied, also audited

Pipeline, all deterministic, all audited:
    1. kill switch — a sentinel blocks every action
    2. freshness   — action, frame, and perception snapshot must agree
    3. grounding   — element ids must exist in the current snapshot
    4. risk tier   — pattern-based; the model never classifies its own action
    5. policy      — T0/T1 auto-approve; T2 requires approval; T3 hard-blocks
    6. execution   — delegated to an Executor (DryRun by default)
    7. audit       — every outcome appended to the hash-chained log
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from enum import Enum

from psoperator.common.schema import PerceptionSnapshot
from psoperator.config import PSOperatorConfig
from psoperator.gatekeeper import killswitch
from psoperator.gatekeeper.approval import ApprovalBackend, ApprovalRequest, CLIApproval
from psoperator.gatekeeper.audit import AuditLog
from psoperator.gatekeeper.executor import DryRunExecutor, Executor
from psoperator.gatekeeper.risk import (
    ActionContext,
    RiskAssessment,
    RiskTier,
    classify,
    load_policy,
)
from psoperator.perception.capture import Frame
from psoperator.runtime.actions import Action, ActionKind
from psoperator.runtime.freshness import FreshnessTracker
from psoperator.runtime.postconditions import (
    MAX_POSTCONDITIONS,
    Postcondition,
    evaluate_postconditions,
)


class DecisionKind(str, Enum):
    EXECUTED = "executed"
    DRY_RUN = "dry-run"
    REJECTED_STALE = "rejected-stale"
    REJECTED_TARGET = "rejected-target"
    KILL_SWITCHED = "kill-switched"
    DENIED = "denied"
    EXECUTION_FAILED = "execution-failed"
    POSTCONDITION_FAILED = "postcondition-failed"
    POSTCONDITION_UNVERIFIED = "postcondition-unverified"
    DONE = "done"
    FAILED = "failed"


_SERVICE_REFUSED_KINDS = frozenset({ActionKind.SCROLL, ActionKind.DRAG})
_INPUT_KINDS = frozenset(
    {
        ActionKind.CLICK,
        ActionKind.RIGHT_CLICK,
        ActionKind.DOUBLE_CLICK,
        ActionKind.TYPE,
        ActionKind.KEY,
    }
)
_KEYBOARD_KINDS = frozenset({ActionKind.TYPE, ActionKind.KEY})


def _service_contract_refusal(
    action: Action, snapshot: PerceptionSnapshot | None
) -> tuple[DecisionKind, str] | None:
    """Why an action falls outside the service contract, or None if it is inside.

    The planner client is untrusted, so the contract is checked here rather
    than relied on from its prompt: no scroll or drag, no coordinate-only or
    unbound input, and keyboard input only into an accessibility element (an
    OCR text box is not a focusable control).
    """
    if action.kind in _SERVICE_REFUSED_KINDS:
        return (
            DecisionKind.DENIED,
            f"{action.kind.value} is not allowed across the service boundary",
        )
    if action.kind not in _INPUT_KINDS:
        return None
    if not action.target_element_id:
        return (
            DecisionKind.REJECTED_TARGET,
            "input must name an element of the attested snapshot",
        )
    element = snapshot.find(action.target_element_id) if snapshot is not None else None
    if element is None:
        return (
            DecisionKind.REJECTED_TARGET,
            "target_element_id is absent from the current perception snapshot",
        )
    if action.kind in _KEYBOARD_KINDS and element.source != "a11y":
        return (
            DecisionKind.REJECTED_TARGET,
            f"keyboard input needs an accessibility element, not {element.source}",
        )
    return None


@dataclass(frozen=True)
class Decision:
    kind: DecisionKind
    action: Action
    risk: RiskAssessment | None
    approver: str
    reason: str
    outcome: str = ""
    after_frame_hash: str | None = None
    postcondition_result: str = ""

    @property
    def approved(self) -> bool:
        return self.kind in (DecisionKind.EXECUTED, DecisionKind.DRY_RUN, DecisionKind.DONE)

    @property
    def terminal(self) -> bool:
        return self.action.kind in (ActionKind.DONE, ActionKind.FAIL)


class Gatekeeper:
    def __init__(
        self,
        config: PSOperatorConfig,
        freshness: FreshnessTracker,
        approval_backend: ApprovalBackend | None = None,
        executor: Executor | None = None,
        post_observer: Callable[[], PerceptionSnapshot] | None = None,
    ) -> None:
        self._config = config
        self._freshness = freshness
        self._approval = approval_backend or CLIApproval()
        self._executor = executor or DryRunExecutor()
        self._post_observer = post_observer
        self._audit = AuditLog(config.audit_log_path)
        self._policy = load_policy(config.risk_policy_path)

    def record_envelope_event(self, receipt: dict) -> None:
        """Append an R-203 envelope-authentication verdict (admitted or a named
        rejection) to the same hash-chained audit the decisions use, so a refused
        forgery leaves a durable, tamper-evident receipt — not just a response.
        The envelope's identity (key, epoch, nonce) is kept, so a receipt can say
        which key or nonce a rejection was about."""
        self._audit.append(
            frame_id=int(receipt.get("frame_id", 0)),
            frame_hash=str(receipt.get("frame_hash", "-")),
            action={
                "envelope": {
                    k: receipt[k]
                    for k in ("key_id", "observer_epoch", "nonce", "detail", "max_nonces", "at")
                    if k in receipt
                }
            },
            tier=-1,  # no risk assessment, the same sentinel as _record
            decision=f"ENVELOPE_{str(receipt['outcome']).upper()}",
            approver="gatekeeper",
            reason=str(receipt.get("reason") or receipt["outcome"]),
        )

    # ------------------------------------------------------------------ API
    def request_action(
        self,
        action: Action,
        frame: Frame,
        context: ActionContext | None = None,
        snapshot: PerceptionSnapshot | None = None,
        *,
        require_bound_input: bool = False,
        postconditions: Sequence[Postcondition] = (),
        before_frame_hash: str | None = None,
    ) -> Decision:
        # 1. global stop — fail closed, including terminal/no-op actions
        if killswitch.is_engaged(self._config.kill_switch_path):
            return self._record(
                DecisionKind.KILL_SWITCHED,
                action,
                None,
                approver="gatekeeper",
                reason="kill switch engaged",
                frame=frame,
            )

        # 1b. R-302: refuse unverifiable requests before approval or real input.
        if len(postconditions) > MAX_POSTCONDITIONS:
            return self._record(
                DecisionKind.DENIED,
                action,
                None,
                "gatekeeper",
                f"at most {MAX_POSTCONDITIONS} postconditions allowed",
                frame,
            )
        if postconditions and self._executor.name != "dry-run" and self._post_observer is None:
            return self._record(
                DecisionKind.DENIED,
                action,
                None,
                "gatekeeper",
                "postconditions require a configured post-action observer",
                frame,
            )

        # 2. freshness — fail closed
        verdict = self._freshness.check(action)
        evidence_mismatch = action.frame_id != frame.frame_id
        snapshot_mismatch = snapshot is not None and (
            snapshot.frame_id != frame.frame_id or snapshot.frame_hash != frame.sha256
        )
        if not verdict.ok or evidence_mismatch or snapshot_mismatch:
            return self._record(
                DecisionKind.REJECTED_STALE,
                action,
                None,
                approver="gatekeeper",
                reason=f"{verdict.status.value}: action frame_id={verdict.action_frame_id} "
                f"frame={frame.frame_id} latest={verdict.latest_frame_id}; "
                f"snapshot_match={not snapshot_mismatch}",
                frame=frame,
            )

        # 2b. service contract (R-306): across the service boundary only the
        # supported kinds are admitted, and all input names an attested element.
        if require_bound_input:
            refusal = _service_contract_refusal(action, snapshot)
            if refusal is not None:
                return self._record(
                    refusal[0], action, None, approver="gatekeeper", reason=refusal[1], frame=frame
                )

        # 3. element binding — reject invented/stale ids, then resolve coordinates
        risk_contexts: tuple[ActionContext, ...] = ()
        if action.target_element_id:
            element = snapshot.find(action.target_element_id) if snapshot is not None else None
            if element is None:
                return self._record(
                    DecisionKind.REJECTED_TARGET,
                    action,
                    None,
                    approver="gatekeeper",
                    reason="target_element_id is absent from the current perception snapshot",
                    frame=frame,
                )
            if action.kind in (
                ActionKind.CLICK,
                ActionKind.RIGHT_CLICK,
                ActionKind.DOUBLE_CLICK,
            ):
                action = replace(action, x=element.center[0], y=element.center[1])
            # Caller context must not lower the tier of an attested element: a
            # planner calling "Delete" "safe" does not make it safe. Policy
            # patterns are regexes (anchored, multi-word), so merging texts can
            # break a match; score each reading on its own and keep the highest.
            attested = ActionContext(target_text=element.label)
            if context is None:
                context = attested
            else:
                risk_contexts = (
                    replace(context, target_text=element.label),
                    attested,
                    context,
                )

        # Coordinate fallbacks must still land inside the observed frame.
        screen_size = getattr(getattr(frame, "image", None), "size", None)
        if screen_size is None and snapshot is not None:
            screen_size = snapshot.screen_size
        points = [(action.x, action.y)]
        if action.kind is ActionKind.DRAG:
            points.append((action.to_x, action.to_y))
        if screen_size is not None and any(
            x is not None
            and y is not None
            and not (0 <= x < screen_size[0] and 0 <= y < screen_size[1])
            for x, y in points
        ):
            return self._record(
                DecisionKind.REJECTED_TARGET,
                action,
                None,
                approver="gatekeeper",
                reason=f"coordinates outside observed frame {screen_size}",
                frame=frame,
            )

        # 4. risk — deterministic and never reads model reasoning
        risk = max(
            (classify(action, c, self._policy) for c in risk_contexts or (context,)),
            key=lambda assessment: assessment.tier,
        )

        # 5. terminal actions never touch devices
        if action.kind is ActionKind.DONE:
            unmet: tuple[str, ...] = ()
            if postconditions:
                unmet = (
                    evaluate_postconditions(
                        postconditions, snapshot, snapshot, baseline_hash=before_frame_hash
                    )
                    if snapshot is not None
                    else ("missing-snapshot",)
                )
            if unmet:
                detail = ", ".join(unmet)
                return self._record(
                    DecisionKind.POSTCONDITION_FAILED,
                    action,
                    risk,
                    "auto:terminal",
                    f"done postconditions unmet: {detail}",
                    frame,
                    postcondition_result=f"failed:unmet:{detail}",
                )
            return self._record(
                DecisionKind.DONE,
                action,
                risk,
                "auto:terminal",
                "task complete",
                frame,
                postcondition_result="passed" if postconditions else "",
            )
        if action.kind is ActionKind.FAIL:
            return self._record(
                DecisionKind.FAILED,
                action,
                risk,
                "auto:terminal",
                action.reason or "agent gave up",
                frame,
            )

        # T3 is a hard block by default: approval is not an override path.
        if risk.tier is RiskTier.T3_DESTRUCTIVE and self._config.hard_block_t3:
            return self._record(
                DecisionKind.DENIED,
                action,
                risk,
                approver="policy",
                reason="T3 destructive action hard-blocked by policy",
                frame=frame,
            )

        needs_approval = (
            risk.tier is RiskTier.T2_SENSITIVE and self._config.require_approval_for_t2
        ) or (risk.tier is RiskTier.T3_DESTRUCTIVE and self._config.require_approval_for_t3)
        if needs_approval:
            ok = self._approval.request(ApprovalRequest(action, risk, frame.frame_id))
            if not ok:
                return self._record(
                    DecisionKind.DENIED,
                    action,
                    risk,
                    f"human:{self._approval.name}",
                    "approval denied/timed out",
                    frame,
                )
            approver = f"human:{self._approval.name}"
        else:
            approver = "auto:tier<=T1"

        # 6. execute; failures are decisions too and must enter the audit chain.
        try:
            outcome = self._executor.execute(action)
        except Exception as exc:  # execution boundary must fail closed
            return self._record(
                DecisionKind.EXECUTION_FAILED,
                action,
                risk,
                approver,
                f"executor failed: {type(exc).__name__}: {exc}",
                frame,
            )
        kind = DecisionKind.DRY_RUN if self._executor.name == "dry-run" else DecisionKind.EXECUTED
        if kind is DecisionKind.DRY_RUN or self._post_observer is None:
            return self._record(
                kind,
                action,
                risk,
                approver,
                "ok",
                frame,
                outcome=outcome,
                postcondition_result="skipped:dry-run" if postconditions else "",
            )
        return self._verify_postconditions(
            action, risk, approver, frame, snapshot, postconditions, outcome
        )

    def _verify_postconditions(
        self,
        action: Action,
        risk: RiskAssessment,
        approver: str,
        frame: Frame,
        snapshot: PerceptionSnapshot | None,
        postconditions: Sequence[Postcondition],
        outcome: str,
    ) -> Decision:
        # R-302: capture fresh evidence after every real execution. A missing
        # or stale after-frame leaves the outcome unknown; unmet checks fail.
        def unverified(code: str, reason: str, after_hash: str | None = None) -> Decision:
            return self._record(
                DecisionKind.POSTCONDITION_UNVERIFIED,
                action,
                risk,
                approver,
                reason,
                frame,
                outcome=outcome,
                after_frame_hash=after_hash,
                postcondition_result=f"failed:{code}",
            )

        assert self._post_observer is not None
        try:
            after = self._post_observer()
        except Exception as exc:
            return unverified(
                "observation-error", f"post-action observation failed: {type(exc).__name__}: {exc}"
            )
        if snapshot is None or after.frame_id <= frame.frame_id:
            code = "missing-snapshot" if snapshot is None else "stale-after-frame"
            return unverified(
                code, f"cannot verify postconditions on frame {after.frame_id}", after.frame_hash
            )
        unmet = evaluate_postconditions(postconditions, snapshot, after)
        if unmet:
            detail = ", ".join(unmet)
            return self._record(
                DecisionKind.POSTCONDITION_FAILED,
                action,
                risk,
                approver,
                f"postconditions unmet: {detail}",
                frame,
                outcome=outcome,
                after_frame_hash=after.frame_hash,
                postcondition_result=f"failed:unmet:{detail}",
            )
        return self._record(
            DecisionKind.EXECUTED,
            action,
            risk,
            approver,
            "ok",
            frame,
            outcome=outcome,
            after_frame_hash=after.frame_hash,
            postcondition_result="passed" if postconditions else "",
        )

    # --------------------------------------------------------------- internals
    def _record(
        self,
        kind: DecisionKind,
        action: Action,
        risk: RiskAssessment | None,
        approver: str,
        reason: str,
        frame: Frame,
        outcome: str = "",
        after_frame_hash: str | None = None,
        postcondition_result: str = "",
    ) -> Decision:
        d = Decision(
            kind, action, risk, approver, reason, outcome, after_frame_hash, postcondition_result
        )
        self._audit.append(
            frame_id=action.frame_id,
            frame_hash=frame.sha256,
            action=action.to_dict(),
            tier=int(risk.tier) if risk else -1,
            decision=kind.value,
            approver=approver,
            reason=reason,
            after_frame_hash=after_frame_hash,
            postcondition_result=postcondition_result,
            execution_result=outcome,
        )
        return d
