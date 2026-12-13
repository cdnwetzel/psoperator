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
        self.fail_with = self.read_fail_with = None

    def controls(self):
        return [
            UiaControl("Edit", "Folder", "root", (1, 2, 3, 4), True, self.values["root"]),
            UiaControl("Button", "Go", "go", (5, 6, 7, 8), True, None),
        ]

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
        env=SANDBOX,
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
    assert _run(capsys, {"op": "act", "action": action}, adapter)[1]["decision"] == "approved"
    code = run_webview_journey_step(
        json.dumps({"op": "act", "action": action}),
        hwnd=0x100,
        adapter_factory=lambda h: adapter,
        class_reader=lambda h: "Tauri Window",
        env={},
    )
    reply = json.loads(capsys.readouterr().out)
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
    "msg",
    [
        "UIA ValuePattern.SetValue failed",
        "post-fill read-back failed",
        "post-fill read-back mismatch",
    ],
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


@pytest.mark.parametrize(
    "payload",
    [
        {**_fill("x"), "postconditions": {"bad": 1}},
        {**_fill("x"), "postconditions": [{"kind": "frame_changed"}]},
        {**_fill("x"), "postconditions": [{"control_value_equals": {"automation_id": None}}]},
        _click(postconditions=[{"control_value_equals": {"automation_id": "root", "text": "x"}}]),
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


def test_find_visible_window_by_class_counts_and_empty_class_rejected(monkeypatch, capsys):
    import ctypes

    fake_dll = SimpleNamespace(
        EnumWindows=lambda cb, lp: 1, IsWindowVisible=lambda h: True, GetWindow=lambda h, g: 0
    )
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k: fake_dll, raising=False)
    monkeypatch.setattr(wj, "_class_of", lambda h: "Other")
    with pytest.raises(WebView2UiaError, match="found 0"):
        wj.find_visible_window_by_class("Tauri Window")
    assert run_webview_journey_step("{}", window_class="") == 1
    assert "webview_bind_failed" in capsys.readouterr().out


def test_cli_stdin_wiring_and_empty_class_fails_closed(monkeypatch, capsys):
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
    assert cli.main(args) == 0 and seen == {
        "raw": '{"op": "observe"}',
        "window_class": "Tauri Window",
        "hwnd": 256,
    }
    with pytest.raises(WebView2UiaError, match="empty class"):
        cli.main(["journey-step", "--request", "{}", "--webview-window-class", ""])
