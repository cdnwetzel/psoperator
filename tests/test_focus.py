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
        foreground_instance=(4242, 777),
        foreground_integrity=0x2000,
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
        _obs(focus_root=0),
        _obs(focus_root=200),
        _obs(target_integrity=0x3000),
        _obs(target_integrity=None),
        _obs(executor_integrity=None),
        _obs(foreground_instance=(9999, 777)),
        _obs(foreground_instance=None),
        _obs(foreground_integrity=0x3000),
        _obs(foreground_integrity=None),
    ]:
        with pytest.raises(FocusCheckError):
            verify_focus(_type(), bad)
    verify_focus(_type(), _obs(target_integrity=0x1000))  # lower integrity is allowed


def test_scroll_drag_and_conflicting_window_handle_are_guarded():
    guard = FocusGuard(_Probe(_obs()), default_hwnd=100)
    guard(Action(ActionKind.SCROLL, 1, x=5, y=5, amount=-3, window_handle=100))
    guard._probe.obs = _obs(foreground_root=200)
    for action in (
        Action(ActionKind.SCROLL, 1, x=5, y=5, amount=-3),
        Action(ActionKind.DRAG, 1, x=5, y=5, to_x=10, to_y=10),
    ):
        with pytest.raises(FocusCheckError):
            guard(action)
    guard._probe.obs = _obs()
    with pytest.raises(FocusCheckError):
        guard(Action(ActionKind.CLICK, 1, x=5, y=5, window_handle=200))


def test_failed_first_probe_does_not_poison_instance_pin():
    guard = FocusGuard(_Probe(_obs(foreground_root=200)), default_hwnd=100)
    with pytest.raises(FocusCheckError):
        guard(Action(ActionKind.CLICK, 1, x=5, y=5))
    assert guard._expected_instance is None
    guard._probe.obs = _obs()
    guard(Action(ActionKind.CLICK, 1, x=5, y=5))
    assert guard._expected_instance == (4242, 777)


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

    unguarded = ExecutorService(real, secret)
    body = {"action": _type().to_dict(), "issued_at": time.time(), "nonce": "n0"}
    assert not unguarded.handle({"body": body, "signature": sign_payload(secret, body)})["ok"]
    dev = ExecutorService(real, secret, allow_unverified_focus=True)
    assert dev.handle({"body": body, "signature": sign_payload(secret, body)})["ok"]

    real_ok = call("n1", _type())
    assert real_ok["ok"] and real.calls == 2

    guard._probe.obs = _obs(foreground_root=200)
    refused = call("n2", _type())
    assert refused["ok"] is False and "foreground window" in refused["error"]
    assert real.calls == 2  # refused before touching the input device

    # Dry-run stays usable without a live display or focus probe.
    from psoperator.gatekeeper.executor import DryRunExecutor

    dry = ExecutorService(DryRunExecutor(), secret, focus_guard=guard)
    body = {
        "action": {"action": "click", "frame_id": 1, "x": 1, "y": 1},
        "issued_at": time.time(),
        "nonce": "n3",
    }
    assert dry.handle({"body": body, "signature": sign_payload(secret, body)})["ok"]


def test_executor_cli_requires_focus_before_opening_backend(tmp_path, monkeypatch, capsys):
    from psoperator import cli

    monkeypatch.setenv("PSOPERATOR_IPC_SECRET_PATH", str(tmp_path / "ipc.secret"))

    def _no_build(*a, **k):
        raise AssertionError("build_executor must not run before CLI focus validation")

    monkeypatch.setattr(cli, "build_executor", _no_build)
    assert cli.main(["executor", "--backend", "pynput"]) == 2
    assert cli.main(["executor", "--backend", "pynput", "--focus-hwnd", "0"]) == 2
    assert cli.main(["executor", "--backend", "ch9329", "--focus-hwnd", "100"]) == 2
    assert "requires --focus-hwnd" in capsys.readouterr().err


def test_session_connected_checks_wts_state_and_arity(monkeypatch):
    import ctypes

    from psoperator.perception import focus

    class _Fn:
        def __init__(self, name, state=0):
            self.name = name
            self.state = state
            self.restype = None
            self.argtypes = None

        def __call__(self, *args):
            if self.name == "WTSQuerySessionInformationW":
                assert len(args) == len(self.argtypes) == 5
                self._buf = ctypes.c_uint32(self.state)
                state_ptr = ctypes.cast(args[3], ctypes.POINTER(ctypes.c_void_p))
                state_ptr[0] = ctypes.addressof(self._buf)
                ctypes.cast(args[4], ctypes.POINTER(ctypes.c_uint32))[0] = 4
                return 1
            return 1

    class _Dll:
        def __init__(self):
            self.fns = {}

        def __getattr__(self, name):
            return self.fns.setdefault(name, _Fn(name))

    dll = _Dll()
    monkeypatch.setattr(focus.os, "name", "nt")
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: dll, raising=False)
    assert focus._session_connected() is True
    dll.fns["WTSQuerySessionInformationW"].state = 4  # WTSDisconnected
    assert focus._session_connected() is False


def test_token_integrity_reads_last_sid_subauthority(monkeypatch):
    import ctypes

    from psoperator.perception import focus

    rid_ptr = ctypes.pointer(ctypes.c_uint32(0x3000))

    class _Fn:
        def __init__(self, name):
            self.name = name
            self.restype = None
            self.argtypes = None

        def __call__(self, *args):
            if self.name == "OpenProcessToken":
                return 1
            if self.name == "GetTokenInformation":
                ctypes.cast(args[2], ctypes.POINTER(ctypes.c_void_p))[0] = 0x1000
                return 1
            if self.name == "GetSidSubAuthorityCount":
                return ctypes.pointer(ctypes.c_ubyte(2))
            if self.name == "GetSidSubAuthority":
                assert args[1] == 1  # count - 1
                return rid_ptr
            return 1

    class _Dll:
        def __getattr__(self, name):
            return _Fn(name)

    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kw: _Dll(), raising=False)
    assert focus._token_integrity(123) == 0x3000
