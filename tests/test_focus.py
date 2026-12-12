"""R-301 window identity and focus verification before real input."""

from __future__ import annotations

import json
import time
from dataclasses import replace

import pytest

from psoperator.common.auth import sign_payload
from psoperator.perception.focus import (
    FocusCheckError,
    FocusGuard,
    FocusObservation,
    verify_focus,
)
from psoperator.runtime.actions import Action, ActionKind, parse_action
from psoperator.services.executor import ExecutorService


def _obs(**kw) -> FocusObservation:
    base = FocusObservation(
        interactive_desktop=True,
        target_alive=True,
        target_visible=True,
        target_minimized=False,
        target_root=100,
        target_instance=(4242, 777),
        target_integrity=0x2000,
        executor_integrity=0x2000,
        foreground_root=100,
        focus_root=100,
    )
    return replace(base, **kw)


def _type() -> Action:
    return Action(ActionKind.TYPE, 1, target_element_id="a11y-1", text="hi", window_handle=100)


def test_verify_focus_accepts_matching_window_and_rejects_drift():
    verify_focus(_type(), _obs())
    verify_focus(Action(ActionKind.CLICK, 1, x=5, y=5, window_handle=100), _obs(focus_root=0))
    for bad in [
        _obs(interactive_desktop=False),
        _obs(target_alive=False),
        _obs(target_visible=False),
        _obs(target_minimized=True),
        _obs(target_instance=None),
        _obs(foreground_root=200),
        _obs(focus_root=200),
        _obs(target_integrity=0x3000),
        _obs(target_integrity=None),
        _obs(executor_integrity=None),
    ]:
        with pytest.raises(FocusCheckError):
            verify_focus(_type(), bad)


def test_verify_focus_requires_bound_window_and_matching_instance_pin():
    unbound = Action(ActionKind.KEY, 1, target_element_id="a11y-1", keys=("enter",))
    with pytest.raises(FocusCheckError):
        verify_focus(unbound, _obs())
    with pytest.raises(FocusCheckError):
        verify_focus(_type(), _obs(), expected_instance=(4242, 999))


def test_action_window_handle_roundtrip_and_validation():
    action = _type()
    wire = action.to_dict()
    assert wire["window_handle"] == 100
    assert parse_action(json.dumps(wire)) == action
    for bad in (0, -1, True):
        with pytest.raises(ValueError):
            Action(ActionKind.CLICK, 1, x=5, y=5, window_handle=bad)


class _Probe:
    def __init__(self, obs):
        self.obs = obs

    def observe(self, hwnd):
        return self.obs


def test_focus_guard_pins_process_instance_on_first_use():
    guard = FocusGuard(_Probe(_obs()), default_hwnd=100)
    guard(Action(ActionKind.CLICK, 1, x=5, y=5))
    guard._probe.obs = _obs(target_instance=(4242, 778))  # pid reused after restart
    with pytest.raises(FocusCheckError):
        guard(Action(ActionKind.CLICK, 1, x=5, y=5))


def test_executor_service_checks_focus_before_real_input():
    secret = b"s" * 32

    class _Real:
        name = "pynput"

        def __init__(self):
            self.calls = 0

        def execute(self, action):
            self.calls += 1
            return "ok"

    real = _Real()
    guard = FocusGuard(_Probe(_obs()), default_hwnd=100)
    service = ExecutorService(real, secret, focus_guard=guard)

    def call(nonce, action):
        body = {"action": action.to_dict(), "issued_at": time.time(), "nonce": nonce}
        return service.handle({"body": body, "signature": sign_payload(secret, body)})

    real.focus = None
    real_ok = call("n1", _type())
    assert real_ok["ok"] and real.calls == 1

    guard._probe.obs = _obs(foreground_root=200)
    refused = call("n2", _type())
    assert refused["ok"] is False and "foreground window" in refused["error"]
    assert real.calls == 1  # refused before touching the input device

    # Dry-run stays usable without a live display or focus probe.
    from psoperator.gatekeeper.executor import DryRunExecutor

    dry = ExecutorService(DryRunExecutor(), secret, focus_guard=guard)
    body = {
        "action": {"action": "click", "frame_id": 1, "x": 1, "y": 1},
        "issued_at": time.time(),
        "nonce": "n3",
    }
    assert dry.handle({"body": body, "signature": sign_payload(secret, body)})["ok"]
