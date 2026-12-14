"""R-302 CLI wiring: run --postcondition(s-file), journey-step, and gatekeeper startup."""

from __future__ import annotations

import json
import time

from PIL import Image

from psoperator import cli
from psoperator.common.attestation import (
    AttestationKey,
    SnapshotSigner,
    provision_attestation_key,
)
from psoperator.common.schema import PerceptionSnapshot, UIElementRef
from psoperator.config import load_config
from psoperator.gatekeeper.audit import verify
from psoperator.perception.capture import Frame
from psoperator.runtime.postconditions import Postcondition
from psoperator.services.gatekeeper import GatekeeperService

EPOCH = "e" * 64
KEY = AttestationKey("observer-v1", b"s" * 32)


def _snapshot(frame_id: int, saved: bool = False) -> PerceptionSnapshot:
    img = Frame.from_image(frame_id, Image.new("RGB", (80, 40), "white" if saved else "black"))
    return PerceptionSnapshot(
        frame_id=frame_id,
        captured_at=1000.0 + frame_id,
        frame_hash=img.sha256,
        screen_size=img.image.size,
        elements=(
            UIElementRef(
                element_id="el-0",
                frame_id=frame_id,
                label="Saved (unmodified)" if saved else "Save",
                bbox=(5, 5, 9, 9),
                source="a11y",
            ),
        ),
    )


def _envelope(frame_id: int):
    snap = _snapshot(frame_id)
    return SnapshotSigner(KEY, observer_epoch=EPOCH).sign(snap, issued_at=snap.captured_at)


def test_parse_postconditions_cli(tmp_path):
    f = tmp_path / "conds.json"
    f.write_text(json.dumps([{"kind": "frame_changed"}]))
    conds = cli._parse_postconditions(["text_present:Saved (unmodified)", "element_absent:el-9"], f)
    assert conds == [
        Postcondition(kind="frame_changed"),
        Postcondition(kind="text_present", value="Saved (unmodified)"),
        Postcondition(kind="element_absent", value="el-9"),
    ]


def test_run_rejects_bad_postcondition_before_planner(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PSOPERATOR_IPC_SECRET_PATH", str(tmp_path / "ipc.secret"))
    assert cli.main(["run", "save", "--postcondition", "text_present:"]) == 2
    assert "invalid postconditions" in capsys.readouterr().err


def test_journey_step_forwards_postconditions(monkeypatch, capsys):
    class _Obs:
        def __init__(self, *a, **k):
            pass

        def observe(self):
            return _envelope(1)

    sent = {}

    def _send(host, port, wire, timeout):
        sent.update(wire)
        return {
            "ok": True,
            "decision": {
                "kind": "executed",
                "reason": "ok",
                "before_frame_hash": "a" * 64,
                "after_frame_hash": "b" * 64,
                "postcondition_result": "passed",
            },
        }

    monkeypatch.setattr(cli, "ObserverClient", _Obs)
    monkeypatch.setattr("psoperator.runtime.service_loop._send_and_recv", _send)
    req = {
        "op": "act",
        "expected_frame_id": 1,
        "expected_frame_hash": _snapshot(1).frame_hash,
        "action": {"kind": "click", "target_element_id": "el-0"},
        "postconditions": [{"kind": "frame_changed"}],
    }
    assert cli.main(["journey-step", "--request", json.dumps(req)]) == 0
    assert sent["postconditions"] == [{"kind": "frame_changed"}]
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "approved"
    assert (out["before_frame_hash"], out["after_frame_hash"]) == ("a" * 64, "b" * 64)

    # A skewed gatekeeper returning executed without verifying postconditions
    # must surface as outcome_unknown (exit 3), never approved.
    monkeypatch.setattr(
        "psoperator.runtime.service_loop._send_and_recv",
        lambda h, p, wire, t: {"ok": True, "decision": {"kind": "executed", "reason": "ok"}},
    )
    assert cli.main(["journey-step", "--request", json.dumps(req)]) == 3
    assert json.loads(capsys.readouterr().out)["decision"] == "outcome_unknown"


def test_run_gatekeeper_single_audit_writer_and_authenticated_post_observer(private, monkeypatch):
    key = provision_attestation_key(private.home / "observer.key", "observer-v1")
    config = load_config(
        audit_log_path=private.home / "audit.jsonl",
        risk_policy_path=private.home / "policy.json",
        kill_switch_path=private.home / "STOP",
        ipc_secret_path=private.home / "ipc.secret",
        observer_attestation_key_path=private.home / "observer.key",
        gate_state_path=private.home / "gate.state",
        observer_epoch=EPOCH,
    )
    now = time.time()
    signer = SnapshotSigner(key, observer_epoch=EPOCH)
    pre = signer.sign(_snapshot(1), issued_at=now - 0.3)
    post = signer.sign(_snapshot(2, True), issued_at=now - 0.2)
    pre2 = signer.sign(_snapshot(3, True), issued_at=now - 0.1)
    forged = SnapshotSigner(AttestationKey("observer-v1", b"x" * 32), observer_epoch=EPOCH).sign(
        _snapshot(4, True), issued_at=now - 0.05
    )
    post_envelopes = iter([post, forged])

    class _Obs:
        def __init__(self, *a, **k):
            pass

        def observe(self):
            return next(post_envelopes)

    class _Exec:
        name = "remote:pynput"

        def __init__(self, *a, **k):
            pass

        def execute(self, action):
            return "clicked"

    captured = {}

    def _serve(
        host,
        port,
        gatekeeper,
        freshness,
        gate,
        *,
        webview_observer=None,
        browser_observer=None,
        browser_port=None,
    ):
        captured["webview_observer"] = webview_observer
        service = GatekeeperService(gatekeeper, freshness, gate, webview_observer=webview_observer)
        captured["ok"] = service.handle(
            {
                "action": {"action": "click", "frame_id": 1, "target_element_id": "el-0"},
                "attestation": pre.model_dump(mode="json"),
                "postconditions": [{"kind": "text_present", "value": "unmodified"}],
            }
        )
        captured["forged"] = service.handle(
            {
                "action": {"action": "click", "frame_id": 3, "target_element_id": "el-0"},
                "attestation": pre2.model_dump(mode="json"),
                "postconditions": [{"kind": "frame_changed"}],
            }
        )

    monkeypatch.setattr(cli, "ObserverClient", _Obs)
    monkeypatch.setattr(cli, "RemoteExecutor", _Exec)
    monkeypatch.setattr(cli, "serve_gatekeeper", _serve)
    assert cli._run_gatekeeper(config) == 0
    assert captured["ok"]["decision"]["postcondition_result"] == "passed"
    assert captured["forged"]["decision"]["kind"] == "postcondition-unverified"
    assert verify(config.audit_log_path).ok
