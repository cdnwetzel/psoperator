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
from dataclasses import dataclass

from psoperator.common.ipc import IPCServer
from psoperator.common.schema import LOWER_SHA256_PATTERN, AttestedSnapshot
from psoperator.gatekeeper.attestation_gate import AttestationGate, EnvelopeRejected
from psoperator.gatekeeper.gatekeeper import Gatekeeper
from psoperator.gatekeeper.risk import ActionContext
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
    ) -> None:
        self._gatekeeper = gatekeeper
        self._freshness = freshness
        self._gate = attestation_gate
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
        )
        return {
            "ok": True,
            "decision": {
                "kind": decision.kind.value,
                "action": decision.action.to_dict(),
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
) -> None:
    service = GatekeeperService(gatekeeper, freshness, attestation_gate)
    IPCServer(host, port).serve_forever(service.handle)
