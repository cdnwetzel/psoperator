"""R-303 WebView2 journey-step bridge: observe, assert_env, fill/click, fail-closed."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace

import pytest
from PIL import Image

from psoperator import cli
from psoperator.perception.capture import Frame
from psoperator.perception.webview_uia import UiaControl, WebView2UiaError
from psoperator.runtime import webview_journey as wj
from psoperator.runtime.webview_journey import EXIT_OUTCOME_UNKNOWN, run_webview_journey_step

SANDBOX = {"NJCOURTS_WRITS_SANDBOX_ROOT": r"C:\Temp\writs-e2e"}


class _FakeAdapter:
    def __init__(self, hwnd):
        self.hwnd, self.values, self.calls = hwnd, {"root": r"C:\example\old"}, []
        self.fail_with = self.read_fail_with = self.controls_fail_with = None
        self.stop_enabled = True
        self.extra_controls = []

    def controls(self, *, automation_id=None):
        if self.controls_fail_with:
            raise self.controls_fail_with
        controls = [
            UiaControl("Edit", "Folder", "root", (1, 2, 3, 4), True, self.values["root"]),
            *self.extra_controls,
        ]
        if ("click", "go") in self.calls:
            controls.append(
                UiaControl("Button", "Stop", "stop", (5, 6, 7, 8), self.stop_enabled, None)
            )
        else:
            controls.append(UiaControl("Button", "Go", "go", (5, 6, 7, 8), True, None))
        return [c for c in controls if automation_id is None or c.automation_id == automation_id]

    def fill(self, aid, text):
        self.calls.append(("fill", aid, text))
        if self.fail_with:
            raise self.fail_with
        self.values[aid] = text

    def read_value(self, aid):
        if self.read_fail_with:
            raise self.read_fail_with
        return self.values[aid]

    def click(self, aid):
        self.calls.append(("click", aid))
        if self.fail_with:
            raise self.fail_with


def _capture():
    return SimpleNamespace(grab=lambda: Frame.from_image(7, Image.new("RGB", (20, 10), "white")))


def _run(capsys, payload, adapter, **kw):
    code = run_webview_journey_step(
        json.dumps(payload),
        hwnd=0x100,
        adapter_factory=lambda h: adapter,
        capture_factory=_capture,
        class_reader=lambda h: "Tauri Window",
        env=kw.pop("env", SANDBOX),
        **kw,
    )
    return code, json.loads(capsys.readouterr().out)


def _fill(text=r"C:\Temp\writs-e2e\writs"):
    return {
        "op": "act",
        "action": {"kind": "fill_uia", "control": {"automation_id": "root"}, "text": text},
        "postconditions": [{"control_value_equals": {"automation_id": "root", "text": text}}],
    }


def _click(hwnd=0x100, **extra):
    return {
        "op": "act",
        "expected_window_handle": hwnd,
        "action": {"kind": "click_uia", "control": {"automation_id": "go"}},
        **extra,
    }


def _assert_unknown(result, reason):
    code, reply = result
    assert (code, reply["decision"], reply["reason_code"]) == (
        EXIT_OUTCOME_UNKNOWN,
        "outcome_unknown",
        reason,
    )


def test_observe_returns_controls_and_frame_hash(capsys):
    code, reply = _run(capsys, {"op": "observe"}, _FakeAdapter(0x100))
    assert (
        code == 0 and reply["state"]["frame_id"] == 7 and reply["state"]["window_handle"] == 0x100
    )
    assert [c["automation_id"] for c in reply["state"]["controls"]] == ["root", "go"]
    assert len(reply["observer"]["frame_hash"]) == 64 and reply["frame_png_b64"]


def test_assert_env_preflight(capsys):
    adapter = _FakeAdapter(0x100)
    action = {
        "kind": "assert_env",
        "name": "NJCOURTS_WRITS_SANDBOX_ROOT",
        "equals": r"C:\Temp\writs-e2e",
    }
    cond = [{"env_equals": {"NJCOURTS_WRITS_SANDBOX_ROOT": r"C:\Temp\writs-e2e"}}]
    assert (
        _run(capsys, {"op": "act", "action": action, "postconditions": cond}, adapter)[1][
            "decision"
        ]
        == "approved"
    )
    bad = [{"env_equals": {"NJCOURTS_WRITS_SANDBOX_ROOT": "other"}}]
    _assert_unknown(
        _run(capsys, {"op": "act", "action": action, "postconditions": bad}, adapter),
        "postcondition-unverified",
    )
    code, reply = _run(capsys, {"op": "act", "action": action}, adapter, env={})
    assert (code, reply["decision"], reply["reason_code"]) == (1, "refused", "sandbox_env_mismatch")


def test_fill_uia_checks_postcondition_readback_and_exit_3(capsys):
    adapter = _FakeAdapter(0x100)
    assert _run(capsys, _fill(), adapter)[1]["decision"] == "approved"
    assert adapter.calls == [("fill", "root", r"C:\Temp\writs-e2e\writs")]
    adapter.read_fail_with = WebView2UiaError("bound window is gone")
    _assert_unknown(_run(capsys, _fill(), adapter), "postcondition-unverified")
    adapter.read_fail_with = None
    adapter.values["root"] = r"N:\wrong"
    bad = {
        **_fill(),
        "postconditions": [{"control_value_equals": {"automation_id": "root", "text": "expected"}}],
    }
    _assert_unknown(_run(capsys, bad, adapter), "postcondition-unverified")


@pytest.mark.parametrize(
    "msg", ["SetValue failed", "post-fill read-back failed", "read-back mismatch"]
)
def test_unverified_write_errors_exit_3(capsys, msg):
    adapter = _FakeAdapter(0x100)
    adapter.fail_with = WebView2UiaError(msg, unverified=True)
    _assert_unknown(_run(capsys, _fill(), adapter), "webview_uia_unverified")


def test_click_invoke_failure_is_outcome_unknown_and_focus_loss_is_refused(capsys):
    adapter = _FakeAdapter(0x100)
    adapter.fail_with = WebView2UiaError("bound window is not the foreground window")
    code, reply = _run(capsys, _click(), adapter)
    assert (code, reply["decision"], reply["reason_code"]) == (1, "refused", "webview_uia_refused")
    adapter.fail_with = WebView2UiaError("UIA InvokePattern.Invoke failed", unverified=True)
    _assert_unknown(_run(capsys, _click(), adapter), "webview_uia_unverified")


@pytest.fixture
def fast_clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(wj.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(wj.time, "sleep", lambda s: now.__setitem__(0, now[0] + max(s, 0.001)))


def test_click_uia_control_present_postcondition(capsys, fast_clock):
    adapter = _FakeAdapter(0x100)
    cond = [{"control_present": {"automation_id": "stop", "enabled": True}}]
    code, reply = _run(capsys, _click(postconditions=cond), adapter)
    assert code == 0 and reply["decision"] == "approved"
    assert adapter.calls == [("click", "go")]

    class _DelayedAdapter(_FakeAdapter):
        def __init__(self, hwnd):
            super().__init__(hwnd)
            self.reads = 0

        def controls(self, *, automation_id=None):
            self.reads += 1
            if self.reads < 4:
                return [
                    c
                    for c in [
                        UiaControl(
                            "Edit", "Folder", "root", (1, 2, 3, 4), True, self.values["root"]
                        )
                    ]
                    if automation_id is None or c.automation_id == automation_id
                ]
            return super().controls(automation_id=automation_id)

    delayed = _DelayedAdapter(0x100)
    code, reply = _run(capsys, _click(postconditions=cond), delayed)
    assert code == 0 and reply["decision"] == "approved" and delayed.reads >= 4

    adapter = _FakeAdapter(0x100)
    gone = [{"control_present": {"automation_id": "go", "enabled": True}}]
    _assert_unknown(_run(capsys, _click(postconditions=gone), adapter), "postcondition-unverified")
    assert adapter.calls == [("click", "go")]

    adapter = _FakeAdapter(0x100)
    adapter.stop_enabled = False
    _assert_unknown(_run(capsys, _click(postconditions=cond), adapter), "postcondition-unverified")

    adapter = _FakeAdapter(0x100)
    adapter.controls_fail_with = WebView2UiaError("UIA tree unreadable")
    _assert_unknown(_run(capsys, _click(postconditions=cond), adapter), "postcondition-unverified")

    adapter = _FakeAdapter(0x100)
    adapter.extra_controls.append(UiaControl("Button", "Stop", "stop", (5, 6, 7, 8), True, None))
    _assert_unknown(_run(capsys, _click(postconditions=cond), adapter), "postcondition-unverified")


def test_fill_uia_control_present_and_enabled_variants(capsys, fast_clock):
    adapter = _FakeAdapter(0x100)
    combined = [
        {"control_value_equals": {"automation_id": "root", "text": r"C:\Temp\writs-e2e\writs"}},
        {"control_present": {"automation_id": "root"}},
    ]
    assert (
        _run(capsys, {**_fill(), "postconditions": combined}, adapter)[1]["decision"] == "approved"
    )

    missing = {**_fill(), "postconditions": [{"control_present": {"automation_id": "gone"}}]}
    _assert_unknown(_run(capsys, missing, _FakeAdapter(0x100)), "postcondition-unverified")

    disabled = _FakeAdapter(0x100)
    disabled.extra_controls.append(UiaControl("Button", "Stop", "stop", (5, 6, 7, 8), False, None))
    only_enabled = {**_click(), "postconditions": [{"control_present": {"automation_id": "stop"}}]}
    assert _run(capsys, only_enabled, disabled)[1]["decision"] == "approved"

    want_disabled = {
        **_click(),
        "postconditions": [{"control_present": {"automation_id": "stop", "enabled": False}}],
    }
    assert _run(capsys, want_disabled, disabled)[1]["decision"] == "approved"

    code, reply = wj._check_postconditions(adapter, [{"env_equals": {"A": "B"}}])
    assert code == EXIT_OUTCOME_UNKNOWN and reply["reason_code"] == "postcondition-unverified"


@pytest.mark.parametrize(
    "payload",
    [
        {**_fill("x"), "postconditions": {"bad": 1}},
        {**_fill("x"), "postconditions": [{"kind": "frame_changed"}]},
        {**_fill("x"), "postconditions": [{"control_value_equals": {"automation_id": None}}]},
        {**_fill("x"), "postconditions": [{"env_equals": {"MODE": "test"}}]},
        {**_fill("x"), "postconditions": [{"control_present": {"automation_id": "root"}}] * 17},
        _click(postconditions=[{"control_value_equals": {"automation_id": "root", "text": "x"}}]),
        _click(
            postconditions=[{"env_equals": {"NJCOURTS_WRITS_SANDBOX_ROOT": r"C:\Temp\writs-e2e"}}]
        ),
        _click(postconditions=[{"control_present": {"automation_id": ""}}]),
        _click(postconditions=[{"control_present": {}}]),
        _click(postconditions=[{"control_present": {"enabled": True}}]),
        _click(postconditions=[{"control_present": {"automation_id": "stop", "enabled": "yes"}}]),
        _click(postconditions=[{"control_present": {"automation_id": "stop", "enabled": 1}}]),
        _click(postconditions=[{"control_present": {"automation_id": "stop", "enabled": None}}]),
        _click(postconditions=[{"control_present": {"automation_id": "stop", "extra": 1}}]),
        {
            "op": "act",
            "action": {"kind": "assert_env", "name": "A", "equals": "B"},
            "postconditions": [{"control_present": {"automation_id": "stop"}}],
        },
        _click(hwnd=True),
        _click(hwnd=0x999),
    ],
)
def test_malformed_postconditions_and_handles_refuse_before_write(capsys, payload):
    adapter = _FakeAdapter(0x100)
    code, reply = _run(capsys, payload, adapter)
    assert (code, reply["decision"]) == (1, "refused") and adapter.calls == []


def test_class_lookup_requires_expected_window_handle_on_act(monkeypatch, capsys):
    adapter = _FakeAdapter(0x100)
    monkeypatch.setattr(wj, "find_visible_window_by_class", lambda cls: 0x100)
    code = run_webview_journey_step(
        json.dumps(_click(hwnd=None)),
        window_class="Tauri Window",
        adapter_factory=lambda h: adapter,
        class_reader=lambda h: "Tauri Window",
        env=SANDBOX,
    )
    reply = json.loads(capsys.readouterr().out)
    assert (code, reply["reason_code"]) == (1, "missing_window_handle") and adapter.calls == []


def test_enum_windows_callback_skips_unreadable_and_checks_counts(monkeypatch, capsys):
    import ctypes

    def _run_enum(hwnds, classes, visible=1, ret=1):
        def _get_class(h, buf, _n):
            if classes[h] is None:
                return 0
            buf.value = classes[h]
            return len(classes[h])

        fake = SimpleNamespace(
            EnumWindows=lambda cb, lp: [cb(h, 0) for h in hwnds] and ret,
            IsWindowVisible=lambda h: visible,
            GetWindow=lambda h, g: 0,
            GetClassNameW=_get_class,
        )
        monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k: fake, raising=False)
        return wj.find_visible_window_by_class("Tauri Window")

    assert _run_enum([10, 20, 30], {10: None, 20: "Other", 30: "Tauri Window"}) == 30
    with pytest.raises(WebView2UiaError, match="found 0"):
        _run_enum([10], {10: "Tauri Window"}, visible=0)
    with pytest.raises(WebView2UiaError, match="found 2"):
        _run_enum([10, 20], {10: "Tauri Window", 20: "Tauri Window"})
    with pytest.raises(WebView2UiaError, match="EnumWindows failed"):
        _run_enum([], {}, ret=0)
    code = run_webview_journey_step("{}", hwnd=0x100, class_reader=lambda h: "Other")
    assert code == 1 and "webview_bind_failed" in capsys.readouterr().out


def test_cli_stdin_wiring_and_empty_class_fails_closed(monkeypatch):
    seen = {}

    def _fake_bridge(raw, *, window_class, hwnd):
        if not window_class:
            raise WebView2UiaError("empty class")
        seen.update(raw=raw, window_class=window_class, hwnd=hwnd)
        print('{"decision": "approved"}')
        return 0

    monkeypatch.setattr(wj, "run_webview_journey_step", _fake_bridge)
    monkeypatch.setattr("sys.stdin", io.StringIO('{"op": "observe"}'))
    args = [
        "journey-step",
        "--request",
        "-",
        "--webview-window-class",
        "Tauri Window",
        "--webview-hwnd",
        "256",
    ]
    assert cli.main(args) == 0 and seen["hwnd"] == 256 and seen["window_class"] == "Tauri Window"
    with pytest.raises(WebView2UiaError, match="empty class"):
        cli.main(["journey-step", "--request", "{}", "--webview-window-class", ""])
