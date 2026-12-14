"""Process-separated gatekeeper service for untrusted planner clients.

This is the trust boundary: a planner — possibly compromised or injected —
connects over IPC and hands the gatekeeper a signed observer envelope. R-203
authenticates that envelope here, before anything downstream trusts the snapshot
inside it. A forged, replayed, stale-epoch, expired, or unknown-key envelope is
refused at this door and never reaches ``request_action``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass

from psoperator.common.ipc import IPCServer
from psoperator.common.schema import LOWER_SHA256_PATTERN, AttestedSnapshot, PerceptionSnapshot
from psoperator.gatekeeper.attestation_gate import AttestationGate, EnvelopeRejected
from psoperator.gatekeeper.gatekeeper import Gatekeeper
from psoperator.gatekeeper.risk import ActionContext
from psoperator.gatekeeper.webview_executor import automation_id_of
from psoperator.perception.webview_snapshot import (
    DEFAULT_ALLOWED_WINDOW_CLASSES,
    MAX_WINDOW_CLASS_CHARS,
)
from psoperator.runtime.actions import parse_action
from psoperator.runtime.freshness import FreshnessTracker
from psoperator.runtime.postconditions import MAX_POSTCONDITIONS, Postcondition


@dataclass(frozen=True)
class FrameEvidence:
    frame_id: int
    sha256: str


class GatekeeperService:
    def __init__(
        self,
        gatekeeper: Gatekeeper,
        freshness: FreshnessTracker,
        attestation_gate: AttestationGate,
        *,
        webview_observer: Callable[[str, int | None], PerceptionSnapshot] | None = None,
        browser_observer: Callable[[int], PerceptionSnapshot] | None = None,
        browser_port: int | None = None,
    ) -> None:
        self._gatekeeper = gatekeeper
        self._freshness = freshness
        self._gate = attestation_gate
        self._webview_observer = webview_observer
        self._browser_observer = browser_observer
        self._browser_port = browser_port
        # The delta baseline for frame_changed / frame_unchanged is the last
        # R-203-admitted snapshot this service saw, never a client claim.
        self._last_attested_hash: str | None = None

    def handle(self, request: dict) -> dict:
        try:
            # Parse + schema-validate only. This does NOT authenticate — a
            # compromised planner can put any well-formed envelope here.
            attestation = AttestedSnapshot.model_validate(request["attestation"])
            action = parse_action(json.dumps(request["action"]))
            context = ActionContext(**request.get("context", {}))
            raw_conds = request.get("postconditions")
            if raw_conds is None:
                raw_conds = []
            if not isinstance(raw_conds, list) or len(raw_conds) > MAX_POSTCONDITIONS:
                raise ValueError(f"postconditions must be a list of at most {MAX_POSTCONDITIONS}")
            postconditions = [Postcondition.model_validate(c) for c in raw_conds]
            before_hash = request.get("before_frame_hash")
            if before_hash is not None and not (
                isinstance(before_hash, str) and re.fullmatch(LOWER_SHA256_PATTERN, before_hash)
            ):
                raise ValueError("invalid before_frame_hash")
            webview_class = request.get("webview_window_class", "")
            webview_hwnd = request.get("webview_hwnd")
            browser_port = request.get("browser_cdp_port")
            if browser_port is not None and (
                type(browser_port) is not int or not 1 <= browser_port <= 65535
            ):
                raise ValueError("invalid browser_cdp_port")
            if webview_class or webview_hwnd is not None:
                if not (
                    isinstance(webview_class, str)
                    and webview_class in DEFAULT_ALLOWED_WINDOW_CLASSES
                    and len(webview_class) <= MAX_WINDOW_CLASS_CHARS
                    and (
                        webview_hwnd is None
                        or (type(webview_hwnd) is int and 0 < webview_hwnd <= 2**63 - 1)
                    )
                ):
                    raise ValueError("invalid or unallow-listed webview target")
        except Exception as exc:
            return {"ok": False, "error": f"invalid request: {type(exc).__name__}: {exc}"}

        # R-203: authenticate the observer envelope before anything trusts it —
        # signature, key, epoch, freshness, replay. Fail closed and receipted.
        try:
            self._gate.admit(attestation)
        except EnvelopeRejected as rejection:
            return {
                "ok": False,
                "error": f"unauthenticated observer envelope: {rejection.reason}",
                "reason": rejection.reason,
            }

        # Only now is the enclosed snapshot cryptographically trusted.
        snapshot = attestation.snapshot
        post_observer = None
        if automation_id_of(action.target_element_id) is not None:
            if (
                webview_hwnd is None
                or action.window_handle is None
                or self._webview_observer is None
            ):
                return {
                    "ok": False,
                    "error": "WebView2 target requires a pinned window_handle and observer",
                }
            if action.window_handle != webview_hwnd:
                return {"ok": False, "error": "WebView2 hwnd does not match action window_handle"}

            def post_observer() -> PerceptionSnapshot:
                assert self._webview_observer is not None
                return self._webview_observer(webview_class, action.window_handle)
        elif (action.target_element_id or "").startswith("browser-"):
            if (
                browser_port is None
                or self._browser_observer is None
                or self._browser_port is None
                or browser_port != self._browser_port
            ):
                return {
                    "ok": False,
                    "error": "browser target requires the pinned browser_cdp_port and observer",
                }

            def post_observer() -> PerceptionSnapshot:
                assert self._browser_observer is not None
                return self._browser_observer(browser_port)

        if before_hash is not None and before_hash != self._last_attested_hash:
            return {
                "ok": False,
                "error": "before_frame_hash does not match the last attested frame",
                "reason": "unattested-baseline",
            }
        baseline_hash = self._last_attested_hash
        self._last_attested_hash = snapshot.frame_hash
        self._freshness.observe(snapshot.frame_id)
        frame = FrameEvidence(snapshot.frame_id, snapshot.frame_hash)
        # R-306: an untrusted client gets only element-bound input of the
        # supported kinds; the in-process loop keeps its looser rules.
        decision = self._gatekeeper.request_action(
            action,
            frame,
            context,
            snapshot,
            require_bound_input=True,
            postconditions=postconditions,
            before_frame_hash=baseline_hash,
            post_observer=post_observer,
        )
        action_dict = decision.action.to_dict()
        if action_dict.get("text"):
            action_dict["text"] = "<redacted>"
        return {
            "ok": True,
            "decision": {
                "kind": decision.kind.value,
                "action": action_dict,
                "risk_tier": int(decision.risk.tier) if decision.risk else None,
                "risk_reasons": list(decision.risk.reasons) if decision.risk else [],
                "approver": decision.approver,
                "reason": decision.reason,
                "outcome": decision.outcome,
                "approved": decision.approved,
                "before_frame_hash": snapshot.frame_hash,
                "after_frame_hash": getattr(decision, "after_frame_hash", None),
                "postcondition_result": getattr(decision, "postcondition_result", ""),
                "audit_seq": getattr(decision, "audit_seq", None),
                "audit_hash": getattr(decision, "audit_hash", ""),
            },
        }


def serve(
    host: str,
    port: int,
    gatekeeper: Gatekeeper,
    freshness: FreshnessTracker,
    attestation_gate: AttestationGate,
    *,
    webview_observer: Callable[[str, int | None], PerceptionSnapshot] | None = None,
    browser_observer: Callable[[int], PerceptionSnapshot] | None = None,
    browser_port: int | None = None,
) -> None:
    service = GatekeeperService(
        gatekeeper,
        freshness,
        attestation_gate,
        webview_observer=webview_observer,
        browser_observer=browser_observer,
        browser_port=browser_port,
    )
    IPCServer(host, port).serve_forever(service.handle)
