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
from psoperator.runtime.service_loop import EXIT_DONE, ServiceLoop
from psoperator.services.gatekeeper import GatekeeperService

EPOCH = "e" * 64
KEY = AttestationKey("observer-v1", b"s" * 32)


def _pc(kind: str, value: str = "") -> Postcondition:
    return Postcondition(kind=kind, value=value)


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
                element_id=f"el-{i}", frame_id=frame_id, label=v, bbox=(5, 5, 9, 9), source="a11y"
            )
            for i, v in enumerate(labels)
        ),
    )


def _envelope(frame_id: int, saved: bool = False, at: float | None = None):
    snap = _snapshot(frame_id, saved)
    return SnapshotSigner(KEY, observer_epoch=EPOCH).sign(snap, issued_at=at or snap.captured_at)


def test_schema_and_evaluator():
    for bad in (("text_present", "  "), ("bogus", "x")):
        with pytest.raises(ValueError):
            _pc(*bad)
    conds = [
        _pc("text_present", "unmodified"),
        _pc("element_present", "el-0"),
        _pc("element_absent", "el-9"),
        _pc("frame_changed"),
    ]
    assert evaluate_postconditions(conds, _snapshot(1), _snapshot(2, True)) == ()
    unmet = evaluate_postconditions(
        [_pc("text_absent", "unmodified"), _pc("frame_unchanged")], _snapshot(1), _snapshot(2, True)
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


def _service(tmp_path, app, with_post_observer=True):
    config = load_config(
        audit_log_path=tmp_path / "audit.jsonl",
        risk_policy_path=tmp_path / "policy.json",
        kill_switch_path=tmp_path / "STOP",
    )
    executor = _Executor(app)
    freshness = FreshnessTracker()
    state = {"after_id": 2}
    post_obs = (
        (lambda: _snapshot(state["after_id"], saved=app["saved"])) if with_post_observer else None
    )
    gatekeeper = Gatekeeper(config, freshness, AutoApprove(), executor, post_observer=post_obs)
    gate = AttestationGate(
        AttestationKeyring([KEY]),
        expected_epoch=EPOCH,
        clock=lambda: 1003.5,
        record=gatekeeper.record_envelope_event,
    )
    return GatekeeperService(gatekeeper, freshness, gate), executor, config, state


def _submit(service, envelope, action, conds):
    att = envelope.model_dump(mode="json")
    return service.handle(
        {
            "action": action.to_dict(),
            "attestation": att,
            "context": {},
            "postconditions": [c.model_dump(mode="json") for c in conds],
        }
    )


def test_executed_postconditions_record_before_after_hashes_and_fail_closed(tmp_path):
    app = {"saved": False}
    service, executor, config, state = _service(tmp_path, app)
    click = Action(ActionKind.CLICK, 1, target_element_id="el-0")
    ok = _submit(service, _envelope(1), click, [_pc("text_present", "unmodified")])
    after_hash = _snapshot(2, True).frame_hash
    got = ok["decision"]
    assert (got["kind"], got["postcondition_result"], got["after_frame_hash"]) == (
        "executed",
        "passed",
        after_hash,
    )
    state["after_id"] = 3
    bad = _submit(
        service,
        _envelope(2, True),
        Action(ActionKind.CLICK, 2, target_element_id="el-0"),
        [_pc("text_absent", "unmodified")],
    )
    assert bad["decision"]["kind"] == "postcondition-failed"
    assert bad["decision"]["postcondition_result"] == "failed:unmet:text_absent:unmodified"
    assert executor.calls == 2  # one execution per request, zero retries

    rows = [json.loads(line) for line in config.audit_log_path.read_text().splitlines()]
    decisions = [r for r in rows if not r["decision"].startswith("ENVELOPE_")]
    first = decisions[0]
    assert (first["frame_hash"], first["after_frame_hash"]) == (_snapshot(1).frame_hash, after_hash)
    assert (first["execution_result"], decisions[1]["decision"]) == ("ok", "postcondition-failed")
    assert verify(config.audit_log_path).ok


def test_done_and_service_loop_require_verified_postconditions(tmp_path):
    service, executor, _, _ = _service(tmp_path, {"saved": False})
    conds = [_pc("text_present", "unmodified"), _pc("frame_changed")]
    done = _submit(service, _envelope(1), Action(ActionKind.DONE, 1), conds)
    assert done["decision"]["kind"] == "postcondition-failed"
    unch = _submit(
        service, _envelope(1, at=1001.1), Action(ActionKind.DONE, 1), [_pc("frame_unchanged")]
    )
    assert unch["decision"]["postcondition_result"] == "passed"
    fresh, fresh_executor, _, _ = _service(tmp_path / "fresh", {"saved": False})
    no_baseline = _submit(fresh, _envelope(1), Action(ActionKind.DONE, 1), [_pc("frame_unchanged")])
    assert no_baseline["decision"]["postcondition_result"] == "failed:unmet:frame_unchanged"
    assert executor.calls == 0 and fresh_executor.calls == 0

    obs_frames = iter([_envelope(1, at=1001.2), _envelope(3, True, at=1003.0)])
    actions = iter(
        [Action(ActionKind.CLICK, 1, target_element_id="el-0"), Action(ActionKind.DONE, 3)]
    )
    planner = SimpleNamespace(plan=lambda snap, goal, history=(): next(actions))
    observer = SimpleNamespace(observe=lambda: next(obs_frames))
    loop = ServiceLoop(
        observer,
        planner,
        transport=lambda h, p, payload, t: service.handle(payload),
        postconditions=conds,
    )
    result = loop.run("save and finish")
    assert result.exit_code == EXIT_DONE
    assert [s.postcondition_result for s in result.steps] == ["", "passed"]


def test_missing_post_observer_and_oversized_list_fail_closed(tmp_path):
    service, executor, _, _ = _service(tmp_path, {"saved": False}, with_post_observer=False)
    click = Action(ActionKind.CLICK, 1, target_element_id="el-0")
    res = _submit(service, _envelope(1), click, [_pc("frame_changed")])
    assert res["decision"]["kind"] == "denied"
    assert executor.calls == 0  # refused BEFORE any real input is sent

    service2, executor2, _, _ = _service(tmp_path / "b", {"saved": False})
    many = [_pc("frame_changed")] * (MAX_POSTCONDITIONS + 1)
    oversized = _submit(service2, _envelope(1), click, many)
    assert oversized["ok"] is False and executor2.calls == 0


def test_done_rejects_a_forged_caller_supplied_baseline(tmp_path):
    service, executor, _, _ = _service(tmp_path, {"saved": False})
    payload = {
        "action": Action(ActionKind.DONE, 2).to_dict(),
        "attestation": _envelope(2).model_dump(mode="json"),
        "context": {},
        "postconditions": [{"kind": "frame_changed"}],
        "before_frame_hash": _snapshot(2).frame_hash,
    }
    reply = service.handle(payload)
    assert reply["ok"] is False and reply["reason"] == "unattested-baseline"
    assert executor.calls == 0
