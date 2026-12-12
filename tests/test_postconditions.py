"""R-302 verified postconditions across schema, gatekeeper audit, and service loop."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from PIL import Image

from psoperator.common.attestation import AttestationKey, AttestationKeyring, SnapshotSigner
from psoperator.common.schema import PerceptionSnapshot, UIElementRef
from psoperator.config import load_config
from psoperator.gatekeeper.approval import AutoApprove
from psoperator.gatekeeper.attestation_gate import AttestationGate
from psoperator.gatekeeper.audit import verify
from psoperator.gatekeeper.gatekeeper import Gatekeeper
from psoperator.perception.capture import Frame
from psoperator.runtime.actions import Action, ActionKind
from psoperator.runtime.freshness import FreshnessTracker
from psoperator.runtime.postconditions import (
    MAX_POSTCONDITIONS,
    Postcondition,
    evaluate_postconditions,
)
from psoperator.runtime.service_loop import EXIT_DONE, EXIT_FAILED, ServiceLoop
from psoperator.services.gatekeeper import GatekeeperService

EPOCH = "e" * 64
KEY = AttestationKey("observer-v1", b"s" * 32)


def _snapshot(frame_id: int, saved: bool = False) -> PerceptionSnapshot:
    img = Frame.from_image(frame_id, Image.new("RGB", (80, 40), "white" if saved else "black"))
    labels = ["Save"] + (["Saved (unmodified)"] if saved else [])
    return PerceptionSnapshot(
        frame_id=frame_id,
        captured_at=1000.0 + frame_id,
        frame_hash=img.sha256,
        screen_size=img.image.size,
        elements=tuple(
            UIElementRef(
                element_id=f"el-{i}",
                frame_id=frame_id,
                label=label,
                bbox=(5, 5, 30, 12),
                control_type="text",
                source="a11y",
            )
            for i, label in enumerate(labels)
        ),
    )


def _envelope(frame_id: int, saved: bool = False, at: float | None = None):
    snap = _snapshot(frame_id, saved)
    return SnapshotSigner(KEY, observer_epoch=EPOCH).sign(snap, issued_at=at or snap.captured_at)


def test_schema_and_evaluator():
    with pytest.raises(ValueError):
        Postcondition(kind="text_present", value="  ")
    conds = [
        Postcondition(kind="text_present", value="unmodified"),
        Postcondition(kind="element_present", value="el-0"),
        Postcondition(kind="element_absent", value="el-9"),
        Postcondition(kind="frame_changed"),
    ]
    assert Postcondition(kind="text_absent", value="merging record")
    assert evaluate_postconditions(conds, _snapshot(1), _snapshot(2, True)) == ()
    unmet = evaluate_postconditions(
        [
            Postcondition(kind="text_absent", value="unmodified"),
            Postcondition(kind="frame_unchanged"),
        ],
        _snapshot(1),
        _snapshot(2, True),
    )
    assert unmet == ("text_absent:unmodified", "frame_unchanged")


class _Executor:
    name = "recording"

    def __init__(self, app):
        self.app = app
        self.calls = 0

    def execute(self, action):
        self.calls += 1
        self.app["saved"] = True
        return "ok"


def _service(tmp_path, app, with_post_observer=True, at=1001.5):
    config = load_config(
        audit_log_path=tmp_path / "audit.jsonl",
        risk_policy_path=tmp_path / "policy.json",
        kill_switch_path=tmp_path / "STOP",
    )
    executor = _Executor(app)
    freshness = FreshnessTracker()
    gatekeeper = Gatekeeper(
        config,
        freshness,
        AutoApprove(),
        executor,
        post_observer=(lambda: _snapshot(2, saved=app["saved"])) if with_post_observer else None,
    )
    gate = AttestationGate(AttestationKeyring([KEY]), expected_epoch=EPOCH, clock=lambda: at)
    return GatekeeperService(gatekeeper, freshness, gate), executor, config


def _submit(service, envelope, action, conds):
    return service.handle(
        {
            "action": action.to_dict(),
            "attestation": envelope.model_dump(mode="json"),
            "context": {},
            "postconditions": [c.model_dump(mode="json") for c in conds],
        }
    )


def test_executed_postconditions_record_before_after_hashes_and_fail_closed(tmp_path):
    app = {"saved": False}
    service, executor, config = _service(tmp_path, app)
    click = Action(ActionKind.CLICK, 1, target_element_id="el-0")
    ok = _submit(
        service, _envelope(1), click, [Postcondition(kind="text_present", value="unmodified")]
    )
    after_hash = _snapshot(2, True).frame_hash
    assert ok["decision"]["kind"] == "executed"
    assert ok["decision"]["postcondition_result"] == "passed"
    assert ok["decision"]["after_frame_hash"] == after_hash

    # App stays saved; the inverted condition fails without retrying the click.
    service._gate = AttestationGate(
        AttestationKeyring([KEY]), expected_epoch=EPOCH, clock=lambda: 1002.5
    )
    bad = _submit(
        service,
        _envelope(2, True),
        Action(ActionKind.CLICK, 2, target_element_id="el-0"),
        [Postcondition(kind="text_absent", value="unmodified")],
    )
    assert bad["decision"]["kind"] == "postcondition-failed"
    assert bad["decision"]["approved"] is False
    assert executor.calls == 2  # one execution per request, zero retries

    rows = [json.loads(line) for line in config.audit_log_path.read_text().splitlines()]
    assert rows[0]["frame_hash"] == _snapshot(1).frame_hash
    assert (rows[0]["after_frame_hash"], rows[0]["postcondition_result"]) == (after_hash, "passed")
    assert rows[1]["decision"] == "postcondition-failed"
    assert verify(config.audit_log_path).ok


def test_done_and_service_loop_require_verified_postconditions(tmp_path):
    service, executor, _ = _service(tmp_path, {"saved": False})
    conds = [Postcondition(kind="text_present", value="unmodified")]
    done = _submit(service, _envelope(1), Action(ActionKind.DONE, 1), conds)
    assert done["decision"]["kind"] == "postcondition-failed"
    assert executor.calls == 0

    planner = SimpleNamespace(
        plan=lambda snap, goal, history=(): Action(ActionKind.DONE, snap.frame_id)
    )
    observer = SimpleNamespace(observe=lambda: _envelope(1))
    unverified = _submit(service, _envelope(1, at=1001.1), Action(ActionKind.DONE, 1), conds)
    loop = ServiceLoop(observer, planner, transport=lambda *a: unverified, postconditions=conds)
    assert loop.run("finish").exit_code == EXIT_FAILED

    verified_reply = {"ok": True, "decision": {"kind": "done", "postcondition_result": "passed"}}
    loop_ok = ServiceLoop(
        observer, planner, transport=lambda *a: verified_reply, postconditions=conds
    )
    result = loop_ok.run("finish")
    assert result.exit_code == EXIT_DONE
    assert result.steps[0].postcondition_result == "passed"


def test_missing_post_observer_and_oversized_list_fail_closed(tmp_path):
    service, executor, _ = _service(tmp_path, {"saved": False}, with_post_observer=False)
    click = Action(ActionKind.CLICK, 1, target_element_id="el-0")
    res = _submit(service, _envelope(1), click, [Postcondition(kind="frame_changed")])
    assert res["decision"]["kind"] == "execution-failed"
    assert res["decision"]["postcondition_result"] == "failed:no-post-observer"
    before = executor.calls
    oversized = _submit(
        service,
        _envelope(1),
        click,
        [Postcondition(kind="frame_changed")] * (MAX_POSTCONDITIONS + 1),
    )
    assert oversized["ok"] is False and executor.calls == before
