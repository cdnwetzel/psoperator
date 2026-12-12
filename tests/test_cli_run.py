"""CLI wiring for `psoperator run` (R-306) and `psoperator journey-step`."""

from __future__ import annotations

import json

import pytest

from psoperator.cli import main
from psoperator.common.schema import (
    AttestedSnapshot,
    PerceptionSnapshot,
    SnapshotAttestationBody,
    UIElementRef,
)
from psoperator.runtime.actions import Action, ActionKind
from psoperator.services.observer_client import ObserverUnavailable


def _attestation(frame_id: int) -> AttestedSnapshot:
    snap = PerceptionSnapshot(
        frame_id=frame_id,
        captured_at=1000.0 + frame_id,
        frame_hash=f"{frame_id:064x}",
        screen_size=(800, 600),
        elements=[
            UIElementRef(
                element_id="btn-save",
                frame_id=frame_id,
                label="Save",
                bbox=(10, 10, 60, 24),
                control_type="button",
                source="a11y",
            )
        ],
    )
    return AttestedSnapshot(
        body=SnapshotAttestationBody(
            signature_version=1,
            key_id="test-key",
            observer_epoch=f"{1:064x}",
            issued_at=1000.0 + frame_id,
            expires_at=1005.0 + frame_id,
            nonce=f"{frame_id:064x}",
            snapshot=snap,
        ),
        signature=f"{frame_id:064x}",
    )


class _FakeObserver:
    def __init__(self, app: dict):
        self.app = app
        self.calls = 0

    def observe(self) -> AttestedSnapshot:
        self.calls += 1
        return _attestation(self.calls)


class _ScriptedPlanner:
    def __init__(self, actions: list[Action]):
        self.actions = list(actions)

    def plan(self, snapshot, goal, history=()):
        return self.actions.pop(0)


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_run_rule_based_done_exits_0(workdir, monkeypatch, capsys):
    app = {"saved": False}
    monkeypatch.setattr("psoperator.cli.ObserverClient", lambda *a, **k: _FakeObserver(app))

    class _Planner(_ScriptedPlanner):
        def __init__(self):
            super().__init__(
                [
                    Action(kind=ActionKind.CLICK, frame_id=1, target_element_id="btn-save"),
                    Action(kind=ActionKind.DONE, frame_id=2),
                ]
            )

        def close(self):
            pass

    monkeypatch.setattr("psoperator.cli._build_planner", lambda cfg, llm: _Planner())
    monkeypatch.setattr(
        "psoperator.runtime.service_loop._send_and_recv",
        lambda h, p, payload, t: {
            "ok": True,
            "decision": {
                "kind": "done" if payload["action"]["action"] == "done" else "executed",
                "reason": "ok",
            },
        },
    )
    assert main(["run", "save", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["exit_code"] == 0
    assert [s["decision"] for s in out["steps"]] == ["executed", "done"]


def test_run_observer_unavailable_exits_2(workdir, monkeypatch, capsys):
    class _Down:
        def __init__(self, *a, **k):
            pass

        def observe(self):
            raise ObserverUnavailable("down")

    monkeypatch.setattr("psoperator.cli.ObserverClient", _Down)
    assert main(["run", "save", "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["exit_code"] == 2


def test_run_lost_reply_exits_3(workdir, monkeypatch, capsys):
    monkeypatch.setattr("psoperator.cli.ObserverClient", lambda *a, **k: _FakeObserver({}))

    class _Planner(_ScriptedPlanner):
        def __init__(self):
            super().__init__(
                [Action(kind=ActionKind.CLICK, frame_id=1, target_element_id="btn-save")]
            )

        def close(self):
            pass

    monkeypatch.setattr("psoperator.cli._build_planner", lambda cfg, llm: _Planner())

    def _lost(*a):
        raise TimeoutError("no reply")

    monkeypatch.setattr("psoperator.runtime.service_loop._send_and_recv", _lost)
    assert main(["run", "save", "--json"]) == 3
    assert json.loads(capsys.readouterr().out)["outcome_unknown"] is True


def test_run_rejects_zero_max_steps(workdir, capsys):
    assert main(["run", "save", "--max-steps", "0"]) == 2
    assert "--max-steps" in capsys.readouterr().err


def test_journey_step_observe_and_act(workdir, monkeypatch, capsys):
    monkeypatch.setattr("psoperator.cli.ObserverClient", lambda *a, **k: _FakeObserver({}))
    assert main(["journey-step", "--request", '{"op":"observe"}']) == 0
    obs = json.loads(capsys.readouterr().out)
    assert obs["state"]["elements"][0]["id"] == "btn-save"
    assert obs["observer"]["key_id"] == "test-key"

    monkeypatch.setattr(
        "psoperator.runtime.service_loop._send_and_recv",
        lambda *a: {"ok": True, "decision": {"kind": "denied", "reason": "policy"}},
    )
    req = json.dumps(
        {
            "op": "act",
            "expected_frame_id": 1,
            "expected_frame_hash": f"{1:064x}",
            "action": {"kind": "click", "target_element_id": "btn-save"},
            "risk": "T1",
        }
    )
    assert main(["journey-step", "--request", req]) == 1
    act = json.loads(capsys.readouterr().out)
    assert act["decision"] == "refused"
    assert act["reason_code"] == "denied"


def test_journey_step_frame_change_refuses_without_calling_gatekeeper(workdir, monkeypatch, capsys):
    class _MovedObserver(_FakeObserver):
        def observe(self):
            return _attestation(99)

    monkeypatch.setattr("psoperator.cli.ObserverClient", lambda *a, **k: _MovedObserver({}))

    def _forbidden(*a):
        raise AssertionError("gatekeeper must not be called on a changed frame")

    monkeypatch.setattr("psoperator.runtime.service_loop._send_and_recv", _forbidden)
    req = json.dumps(
        {
            "op": "act",
            "expected_frame_id": 1,
            "expected_frame_hash": f"{1:064x}",
            "action": {"kind": "click", "frame_id": 1, "target_element_id": "btn-save"},
        }
    )
    assert main(["journey-step", "--request", req]) == 1
    assert json.loads(capsys.readouterr().out)["reason_code"] == "frame_changed"


@pytest.mark.parametrize(
    "extra",
    [
        {"expected_frame_id": 0, "expected_frame_hash": f"{1:064x}"},
        {"expected_frame_id": True, "expected_frame_hash": f"{1:064x}"},
        {"expected_frame_id": 1},
        {"expected_frame_hash": f"{1:064x}"},
    ],
)
def test_journey_step_missing_or_falsy_frame_evidence_is_refused(
    workdir, monkeypatch, capsys, extra
):
    monkeypatch.setattr("psoperator.cli.ObserverClient", lambda *a, **k: _FakeObserver({}))

    def _forbidden(*a):
        raise AssertionError("gatekeeper must not be called without valid frame evidence")

    monkeypatch.setattr("psoperator.runtime.service_loop._send_and_recv", _forbidden)
    req = json.dumps(
        {"op": "act", "action": {"kind": "click", "target_element_id": "btn-save"}, **extra}
    )
    assert main(["journey-step", "--request", req]) == 1
    assert json.loads(capsys.readouterr().out)["reason_code"] in (
        "missing_frame_evidence",
        "frame_changed",
    )


def test_journey_step_hash_only_mismatch_is_refused(workdir, monkeypatch, capsys):
    monkeypatch.setattr("psoperator.cli.ObserverClient", lambda *a, **k: _FakeObserver({}))
    monkeypatch.setattr(
        "psoperator.runtime.service_loop._send_and_recv",
        lambda *a: (_ for _ in ()).throw(AssertionError("no gatekeeper call")),
    )
    req = json.dumps(
        {
            "op": "act",
            "expected_frame_id": 1,
            "expected_frame_hash": "f" * 64,
            "action": {"kind": "click", "target_element_id": "btn-save"},
        }
    )
    assert main(["journey-step", "--request", req]) == 1
    assert json.loads(capsys.readouterr().out)["reason_code"] == "frame_changed"


def test_config_rejects_non_finite_model_timeout(monkeypatch):
    from psoperator.config import PSOperatorConfig

    for bad in ("inf", "nan", "0", "99999"):
        monkeypatch.setenv("PSOPERATOR_MODEL_TIMEOUT_S", bad)
        with pytest.raises(ValueError):
            PSOperatorConfig()


def test_journey_step_lost_reply_maps_to_outcome_unknown(workdir, monkeypatch, capsys):
    monkeypatch.setattr("psoperator.cli.ObserverClient", lambda *a, **k: _FakeObserver({}))

    def _lost(*a):
        from psoperator.common.ipc import IPCError

        raise IPCError("peer closed")

    monkeypatch.setattr("psoperator.runtime.service_loop._send_and_recv", _lost)
    req = json.dumps(
        {
            "op": "act",
            "expected_frame_id": 1,
            "expected_frame_hash": f"{1:064x}",
            "action": {"kind": "click", "target_element_id": "btn-save"},
        }
    )
    assert main(["journey-step", "--request", req]) == 3
    assert json.loads(capsys.readouterr().out)["decision"] == "outcome_unknown"
