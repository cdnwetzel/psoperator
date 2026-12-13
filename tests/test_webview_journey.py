"""R-303 WebView2 journey-step bridge: observe, assert_env, fill/click, fail-closed."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from PIL import Image

from psoperator.perception.capture import Frame
from psoperator.perception.webview_uia import UiaControl, WebView2UiaError
from psoperator.runtime.webview_journey import run_webview_journey_step


class _FakeAdapter:
    def __init__(self, hwnd):
        self.hwnd = hwnd
        self.values = {"root": r"C:\example\old"}
        self.calls = []
        self.fail_with: Exception | None = None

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
        env={"NJCOURTS_WRITS_SANDBOX_ROOT": r"C:\Temp\writs-e2e"},
        **kw,
    )
    return code, json.loads(capsys.readouterr().out)


def test_observe_returns_controls_and_frame_hash(capsys):
    code, reply = _run(capsys, {"op": "observe"}, _FakeAdapter(0x100))
    assert code == 0
    assert reply["state"]["frame_id"] == 7 and reply["state"]["window_handle"] == 0x100
    assert [c["automation_id"] for c in reply["state"]["controls"]] == ["root", "go"]
    assert len(reply["observer"]["frame_hash"]) == 64 and reply["frame_png_b64"]


@pytest.mark.parametrize("env_ok", [True, False])
def test_assert_env_preflight(capsys, env_ok):
    adapter = _FakeAdapter(0x100)
    action = {
        "kind": "assert_env",
        "name": "NJCOURTS_WRITS_SANDBOX_ROOT",
        "equals": r"C:\Temp\writs-e2e",
    }
    if env_ok:
        code, reply = _run(capsys, {"op": "act", "action": action}, adapter)
        assert (code, reply["decision"]) == (0, "approved")
    else:
        code = run_webview_journey_step(
            json.dumps({"op": "act", "action": action}),
            hwnd=0x100,
            adapter_factory=lambda h: adapter,
            env={},
        )
        reply = json.loads(capsys.readouterr().out)
        assert (code, reply["reason_code"]) == (1, "sandbox_env_mismatch")


def test_fill_uia_checks_postcondition_readback(capsys):
    adapter = _FakeAdapter(0x100)
    action = {
        "kind": "fill_uia",
        "control": {"automation_id": "root"},
        "text": r"C:\Temp\writs-e2e\writs",
    }
    cond = [{"control_value_equals": {"automation_id": "root", "text": r"C:\Temp\writs-e2e\writs"}}]
    code, reply = _run(capsys, {"op": "act", "action": action, "postconditions": cond}, adapter)
    assert (code, reply["decision"]) == (0, "approved")
    assert adapter.calls == [("fill", "root", r"C:\Temp\writs-e2e\writs")]

    adapter._orig_read = adapter.read_value
    adapter.read_value = lambda aid: r"N:\wrong"
    code, reply = _run(capsys, {"op": "act", "action": action, "postconditions": cond}, adapter)
    assert (code, reply["reason_code"]) == (1, "postcondition-unverified")


def test_click_and_focus_refusal_and_outcome_unknown(capsys):
    adapter = _FakeAdapter(0x100)
    code, reply = _run(
        capsys,
        {"op": "act", "action": {"kind": "click_uia", "control": {"automation_id": "go"}}},
        adapter,
    )
    assert (code, reply["decision"]) == (0, "approved") and adapter.calls == [("click", "go")]

    adapter.fail_with = WebView2UiaError("bound window is not the foreground window")
    code, reply = _run(
        capsys,
        {"op": "act", "action": {"kind": "click_uia", "control": {"automation_id": "go"}}},
        adapter,
    )
    assert (code, reply["reason_code"]) == (1, "webview_uia_refused")

    adapter.fail_with = WebView2UiaError("post-fill read-back mismatch on 'root'")
    code, reply = _run(
        capsys,
        {
            "op": "act",
            "action": {"kind": "fill_uia", "control": {"automation_id": "root"}, "text": "x"},
        },
        adapter,
    )
    assert (code, reply["reason_code"]) == (1, "webview_uia_unverified")


def test_window_change_and_bad_json_fail_closed(capsys):
    adapter = _FakeAdapter(0x100)
    code, reply = _run(
        capsys,
        {
            "op": "act",
            "expected_window_handle": 0x999,
            "action": {"kind": "click_uia", "control": {"automation_id": "go"}},
        },
        adapter,
    )
    assert (code, reply["reason_code"]) == (1, "window_changed") and adapter.calls == []
    assert run_webview_journey_step("{bad", hwnd=0x100) == 1
    assert json.loads(capsys.readouterr().out)["error"].startswith("invalid JSON")
