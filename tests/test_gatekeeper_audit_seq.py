"""GatekeeperService returns audit_seq and audit_hash for approved and refused rows."""

from __future__ import annotations

import json

from psoperator.common.attestation import AttestationKey, AttestationKeyring, SnapshotSigner
from psoperator.common.schema import PerceptionSnapshot, UIElementRef
from psoperator.config import load_config
from psoperator.gatekeeper.approval import ApprovalBackend
from psoperator.gatekeeper.attestation_gate import AttestationGate
from psoperator.gatekeeper.audit import verify
from psoperator.gatekeeper.executor import DryRunExecutor
from psoperator.gatekeeper.gatekeeper import Gatekeeper
from psoperator.runtime.freshness import FreshnessTracker
from psoperator.services.gatekeeper import GatekeeperService

KEY = AttestationKey("observer-audit", b"a" * 32, created_at=90.0)
EPOCH = "e" * 64


class _DenyApproval(ApprovalBackend):
    name = "deny-test"

    def request(self, approval_request) -> bool:
        return False


def _service(tmp_path):
    config = load_config(
        audit_log_path=tmp_path / "audit.jsonl",
        risk_policy_path=tmp_path / "policy.json",
        kill_switch_path=tmp_path / "STOP",
    )
    freshness = FreshnessTracker()
    gatekeeper = Gatekeeper(config, freshness, _DenyApproval(), DryRunExecutor())
    gate = AttestationGate(
        AttestationKeyring([KEY]),
        expected_epoch=EPOCH,
        clock=lambda: 101.5,
        record=gatekeeper.record_envelope_event,
    )
    return GatekeeperService(gatekeeper, freshness, gate), config.audit_log_path


def _request(text: str = "", frame_id: int = 7) -> dict:
    elements = (
        (
            UIElementRef(
                element_id="el-1",
                frame_id=frame_id,
                label="Send invoice",
                bbox=(0, 0, 10, 10),
                control_type="button",
                source="a11y",
            ),
        )
        if text
        else ()
    )
    snap = PerceptionSnapshot(
        frame_id=frame_id,
        captured_at=100.0,
        frame_hash="f" * 64,
        screen_size=(80, 60),
        elements=elements,
    )
    envelope = SnapshotSigner(KEY, ttl_s=10.0, observer_epoch=EPOCH).sign(snap, issued_at=100.5)
    action = (
        {"action": "type", "text": text, "frame_id": frame_id, "target_element_id": "el-1"}
        if text
        else {"action": "wait", "seconds": 0.001, "frame_id": frame_id}
    )
    return {
        "attestation": envelope.model_dump(mode="json"),
        "action": action,
        "context": {"target_text": "Send invoice"} if text else {},
    }


def test_audit_seq_and_hash_returned_for_approved_and_denied_rows(tmp_path):
    service, audit_path = _service(tmp_path)
    first = service.handle(_request(frame_id=7))
    second = service.handle(_request("send invoice", frame_id=8))
    assert first["ok"] is True and first["decision"]["kind"] == "dry-run"
    assert second["ok"] is True and second["decision"]["kind"] == "denied"
    rows = [json.loads(line) for line in audit_path.read_text().splitlines()]
    for reply, decision in ((first, "dry-run"), (second, "denied")):
        row = next(r for r in rows if r["decision"] == decision)
        assert (reply["decision"]["audit_seq"], reply["decision"]["audit_hash"]) == (
            row["seq"],
            row["hash"],
        )
    assert verify(audit_path).ok is True
