"""R-306 ServiceLoop: multi-step simulated run + fail-closed stop semantics."""

from __future__ import annotations

import socket
import threading

import pytest

from psoperator.common.ipc import IPCError, recv_json, send_json
from psoperator.common.schema import (
    AttestedSnapshot,
    PerceptionSnapshot,
    SnapshotAttestationBody,
    UIElementRef,
)
from psoperator.runtime.actions import Action, ActionKind
from psoperator.runtime.service_loop import (
    EXIT_DONE,
    EXIT_FAILED,
    EXIT_OUTCOME_UNKNOWN,
    EXIT_UNAVAILABLE,
    ServiceLoop,
)
from psoperator.services.observer_client import ObserverUnavailable


def _attestation(frame_id: int, saved: bool = False) -> AttestedSnapshot:
    elements = [
        UIElementRef(
            element_id="btn-save",
            frame_id=frame_id,
            label="Save",
            bbox=(10, 10, 60, 24),
            control_type="button",
            source="a11y",
        )
    ]
    snap = PerceptionSnapshot(
        frame_id=frame_id,
        captured_at=1000.0 + frame_id,
        frame_hash=f"{frame_id:064x}",
        screen_size=(800, 600),
        elements=elements,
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
        return _attestation(self.calls, self.app.get("saved", False))


class _ScriptedPlanner:
    def __init__(self, actions: list[Action]):
        self.actions = list(actions)
        self.histories: list[tuple] = []

    def plan(self, snapshot, goal, history=()):
        self.histories.append(tuple(history))
        return self.actions.pop(0)


class _FakeExecutorGatekeeper:
    """Simulated gatekeeper + executor: a click on btn-save mutates the app."""

    def __init__(self, app: dict):
        self.app = app
        self.executions = 0

    def __call__(self, host, port, payload, timeout):
        wire = {k: v for k, v in payload["action"].items() if k != "action"}
        action = Action(
            **{
                **wire,
                "kind": ActionKind(payload["action"]["action"]),
                "keys": tuple(payload["action"].get("keys", ())),
            }
        )
        if action.kind is ActionKind.DONE:
            return {"ok": True, "decision": {"kind": "done", "reason": "task complete"}}
        if action.kind is ActionKind.FAIL:
            return {"ok": True, "decision": {"kind": "failed", "reason": action.reason or "fail"}}
        if action.target_element_id != "btn-save":
            return {
                "ok": True,
                "decision": {"kind": "rejected-target", "reason": "not in snapshot"},
            }
        self.executions += 1
        self.app["saved"] = True
        return {
            "ok": True,
            "decision": {"kind": "executed", "reason": "saved"},
        }


class TestSimulatedMultiStep:
    def test_done_exits_0_and_passes_history_to_later_steps(self):
        app = {"saved": False}
        planner = _ScriptedPlanner(
            [
                Action(kind=ActionKind.CLICK, frame_id=1, target_element_id="btn-save"),
                Action(kind=ActionKind.DONE, frame_id=2),
            ]
        )
        result = ServiceLoop(
            _FakeObserver(app), planner, transport=_FakeExecutorGatekeeper(app)
        ).run("save the document")
        assert result.exit_code == EXIT_DONE
        assert result.outcome_unknown is False
        assert app["saved"] is True
        assert planner.histories[0] == ()
        assert len(planner.histories[1]) == 1
        assert planner.histories[1][0].decision == "executed"

    def test_over_real_loopback_ipc_server(self):
        """Exercise the real length-prefixed JSON IPC codec on loopback."""
        app = {"saved": False}
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.bind(("127.0.0.1", 0))
        server_sock.listen(4)
        port = server_sock.getsockname()[1]
        server_sock.close()
        stop = threading.Event()

        def _serve_two():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("127.0.0.1", port))
                srv.listen(4)
                srv.settimeout(5)
                try:
                    for _ in range(2):
                        conn, _ = srv.accept()
                        with conn:
                            payload = recv_json(conn)
                            reply = _FakeExecutorGatekeeper(app)(None, None, payload, 1.0)
                            send_json(conn, reply)
                except OSError:
                    return
            stop.set()

        t = threading.Thread(target=_serve_two)
        t.start()
        planner = _ScriptedPlanner(
            [
                Action(kind=ActionKind.CLICK, frame_id=1, target_element_id="btn-save"),
                Action(kind=ActionKind.DONE, frame_id=2),
            ]
        )
        loop = ServiceLoop(_FakeObserver(app), planner, "127.0.0.1", port, ipc_timeout_s=3.0)
        result = loop.run("save")
        t.join(timeout=5)
        assert stop.is_set()
        assert result.exit_code == EXIT_DONE
        assert app["saved"] is True


class TestStopSemantics:
    @pytest.mark.parametrize(
        "kind", ["denied", "kill-switched", "rejected-stale", "rejected-target", "execution-failed"]
    )
    def test_non_executed_decisions_stop_and_never_resubmit(self, kind):
        calls = []

        def _transport(host, port, payload, timeout):
            calls.append(payload)
            return {"ok": True, "decision": {"kind": kind, "reason": "refused"}}

        planner = _ScriptedPlanner(
            [
                Action(kind=ActionKind.CLICK, frame_id=1, target_element_id="btn-save"),
                Action(kind=ActionKind.DONE, frame_id=2),
            ]
        )
        result = ServiceLoop(_FakeObserver({}), planner, transport=_transport).run("save")
        assert result.exit_code == EXIT_FAILED
        assert len(calls) == 1, "a refused or failed action must never be resubmitted"

    def test_lost_reply_after_send_is_outcome_unknown_exit_3(self):
        calls = []

        def _lost(host, port, payload, timeout):
            calls.append(payload)
            raise TimeoutError("timed out waiting for gatekeeper")

        planner = _ScriptedPlanner(
            [
                Action(kind=ActionKind.CLICK, frame_id=1, target_element_id="btn-save"),
            ]
        )
        result = ServiceLoop(_FakeObserver({}), planner, transport=_lost).run("save")
        assert result.exit_code == EXIT_OUTCOME_UNKNOWN
        assert result.outcome_unknown is True
        assert len(calls) == 1

    def test_malformed_reply_is_outcome_unknown_exit_3(self):
        def _bad(host, port, payload, timeout):
            raise IPCError("invalid JSON message")

        planner = _ScriptedPlanner(
            [
                Action(kind=ActionKind.CLICK, frame_id=1, target_element_id="btn-save"),
            ]
        )
        result = ServiceLoop(_FakeObserver({}), planner, transport=_bad).run("save")
        assert result.exit_code == EXIT_OUTCOME_UNKNOWN

    def test_envelope_rejection_ok_false_is_plain_failure(self):
        planner = _ScriptedPlanner(
            [
                Action(kind=ActionKind.CLICK, frame_id=1, target_element_id="btn-save"),
            ]
        )
        result = ServiceLoop(
            _FakeObserver({}),
            planner,
            transport=lambda *a: {"ok": False, "error": "bad envelope"},
        ).run("save")
        assert result.exit_code == EXIT_FAILED
        assert result.outcome_unknown is False

    def test_planner_exception_exits_1_not_traceback(self):
        class _BadPlanner:
            def plan(self, snapshot, goal, history=()):
                raise ValueError("invented element id")

        result = ServiceLoop(_FakeObserver({}), _BadPlanner()).run("save")
        assert result.exit_code == EXIT_FAILED
        assert "invented element id" in result.reason

    def test_observer_unavailable_exits_2(self):
        class _Down:
            def observe(self):
                raise ObserverUnavailable("observer down")

        result = ServiceLoop(_Down(), _ScriptedPlanner([])).run("save")
        assert result.exit_code == EXIT_UNAVAILABLE

    def test_step_budget_exhaustion_exits_1(self):
        planner = _ScriptedPlanner(
            [
                Action(kind=ActionKind.CLICK, frame_id=1, target_element_id="btn-save"),
            ]
        )
        result = ServiceLoop(_FakeObserver({}), planner, transport=_FakeExecutorGatekeeper({})).run(
            "save", max_steps=1
        )
        assert result.exit_code == EXIT_FAILED
        assert "budget exhausted" in result.reason

    def test_done_traverses_gatekeeper_and_honors_refusal(self):
        planner = _ScriptedPlanner([Action(kind=ActionKind.DONE, frame_id=1)])
        calls = []

        def _kill_switched(host, port, payload, timeout):
            calls.append(payload["action"]["action"])
            return {
                "ok": True,
                "decision": {"kind": "kill-switched", "reason": "kill switch engaged"},
            }

        result = ServiceLoop(_FakeObserver({}), planner, transport=_kill_switched).run("save")
        assert calls == ["done"]
        assert result.exit_code == EXIT_FAILED
        assert result.steps[0].decision == "kill-switched"

    def test_invalid_timeout_refused_at_construction(self):
        with pytest.raises(ValueError):
            ServiceLoop(_FakeObserver({}), _ScriptedPlanner([]), ipc_timeout_s=0)
