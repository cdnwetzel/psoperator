"""R-303 window-scoped WebView2 UIA provider: pinning, foreground gate, read-back."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from psoperator.perception.webview_uia import WebView2Uia, WebView2UiaError


class _FakeValuePattern:
    def __init__(self, owner):
        self.owner = owner

    @property
    def CurrentValue(self):
        return self.owner._value

    def SetValue(self, text):
        self.owner.calls.append(("SetValue", text))
        if self.owner._raise_com:
            raise RuntimeError("COM SetValue failed")
        if not self.owner._ignore_set:
            self.owner._value = text


class _FakeInvokePattern:
    def __init__(self, owner):
        self.owner = owner

    def Invoke(self):
        self.owner.calls.append(("Invoke",))
        if self.owner._raise_com:
            raise RuntimeError("COM Invoke failed")


class _FakeWrapper:
    def __init__(
        self, control_type, automation_id="", name="", value="", enabled=True, children=()
    ):
        self.element_info = SimpleNamespace(
            control_type=control_type, automation_id=automation_id, name=name, element=object()
        )
        self._rect = SimpleNamespace(left=10, top=20, right=110, bottom=50)
        self._enabled = enabled
        self._value = value
        self._children = list(children)
        self._ignore_set = False
        self._raise_com = False
        self.calls = []

    def rectangle(self):
        return self._rect

    def is_enabled(self):
        return self._enabled

    def iter_children(self):
        return iter(self._children)


def _fake_pattern(wrapper, name):
    if wrapper.element_info.control_type != ("Edit" if name == "Value" else "Button"):
        raise WebView2UiaError("pattern unsupported")
    return _FakeValuePattern(wrapper) if name == "Value" else _FakeInvokePattern(wrapper)


def _fixture():
    state = {"fg": 0x100, "instance": (4242, 77, "app.exe"), "children": []}
    case_edit = _FakeWrapper("Edit", "list", "Cases", "old")
    root_edit = _FakeWrapper("Edit", "root", "Writs folder", r"N:\old")
    go_btn = _FakeWrapper("Button", "go", "Go")
    state["children"] = [case_edit, root_edit, go_btn]
    adapter = WebView2Uia(
        0x100,
        root_factory=lambda hwnd: _FakeWrapper("Window", children=state["children"]),
        foreground_hwnd=lambda: state["fg"],
        process_of_fn=lambda hwnd: state["instance"],
        pattern_getter=_fake_pattern,
    )
    return adapter, state, case_edit, root_edit, go_btn


@pytest.mark.parametrize("bad", [0, -1, True, "0x100"])
def test_construction_rejects_bad_handles(bad):
    with pytest.raises(ValueError):
        WebView2Uia(bad, process_of_fn=lambda h: (1, 1, "x"))


def test_controls_filters_and_reads_values():
    adapter, _, _, _, _ = _fixture()
    edits = adapter.controls(control_type="Edit")
    assert [(c.automation_id, c.value, c.rect) for c in edits] == [
        ("list", "old", (10, 20, 110, 50)),
        ("root", r"N:\old", (10, 20, 110, 50)),
    ]
    go = adapter.controls(automation_id="go")
    assert len(go) == 1 and go[0].value is None and go[0].enabled


def test_process_instance_is_pinned_before_read_or_write():
    adapter, state, case_edit, _, _ = _fixture()
    state["instance"] = (9999, 88, "app.exe")  # HWND reused by a new process
    with pytest.raises(WebView2UiaError, match="different process instance"):
        adapter.controls()
    with pytest.raises(WebView2UiaError, match="different process instance"):
        adapter.fill("list", "x")
    assert case_edit.calls == []


def test_subtree_node_budget_fails_closed():
    adapter, _, _, _, _ = _fixture()
    bounded = WebView2Uia(
        0x100,
        root_factory=lambda h: adapter._root(),
        process_of_fn=lambda h: (4242, 77, "app.exe"),
        pattern_getter=_fake_pattern,
        max_nodes=2,
    )
    with pytest.raises(WebView2UiaError, match="exceeds 2 nodes"):
        bounded.controls()


@pytest.mark.parametrize(
    "mode, expected", [("error", "child enumeration failed"), ("depth", "maximum depth 64")]
)
def test_subtree_fails_closed_on_child_error_and_depth_cap(mode, expected):
    _, _, case_edit, _, _ = _fixture()

    class _Broken(_FakeWrapper):
        def iter_children(self):
            raise RuntimeError("COM tree walk failed")

    node = _Broken("Window")
    if mode == "depth":
        for _ in range(65):
            node = _FakeWrapper("Pane", children=[node])
    adapter = WebView2Uia(
        0x100,
        root_factory=lambda h: node,
        process_of_fn=lambda h: (4242, 77, "app.exe"),
        pattern_getter=_fake_pattern,
    )
    with pytest.raises(WebView2UiaError, match=expected):
        adapter.controls()


@pytest.mark.parametrize(
    "setup, expected",
    [
        (lambda s: s["children"].clear(), "got 0"),
        (lambda s: s["children"].append(_FakeWrapper("Edit", "list")), "got 2"),
        (lambda s: setattr(s["children"][0], "_enabled", False), "is disabled"),
    ],
)
def test_fill_refuses_missing_duplicate_or_disabled_controls(setup, expected):
    adapter, state, case_edit, _, _ = _fixture()
    setup(state)
    with pytest.raises(WebView2UiaError, match=expected):
        adapter.fill("list", "G2600600 MER-DC-004505-26")
    assert case_edit.calls == []


def test_fill_and_click_require_foreground_before_acting():
    adapter, state, case_edit, _, go_btn = _fixture()
    state["fg"] = 0x999  # a modal dialog or notification owns the foreground
    with pytest.raises(WebView2UiaError, match="not the foreground window"):
        adapter.fill("list", "secret text")
    with pytest.raises(WebView2UiaError, match="not the foreground window"):
        adapter.click("go")
    assert case_edit.calls == [] and go_btn.calls == []


def test_focus_loss_during_control_resolution_blocks_the_com_write():
    adapter, state, case_edit, _, _ = _fixture()
    fg_reads = iter([0x100, 0x999])
    adapter._foreground_hwnd = lambda: next(fg_reads, 0x999)
    with pytest.raises(WebView2UiaError, match="not the foreground window"):
        adapter.fill("list", "secret text")
    assert case_edit.calls == []


def test_fill_sets_value_verifies_readback_and_returns_hash():
    adapter, _, case_edit, _, go_btn = _fixture()
    digest = adapter.fill("list", "G2600600 MER-DC-004505-26")
    assert digest == hashlib.sha256(b"G2600600 MER-DC-004505-26").hexdigest()
    assert case_edit.calls == [("SetValue", "G2600600 MER-DC-004505-26")]
    adapter.click("go")
    assert go_btn.calls == [("Invoke",)]


@pytest.mark.parametrize("method, args", [("fill", ("list", "x")), ("click", ("go",))])
def test_com_pattern_failures_propagate_as_webview_errors(method, args):
    adapter, state, case_edit, _, go_btn = _fixture()
    state["children"][0 if method == "fill" else 2]._raise_com = True
    with pytest.raises(WebView2UiaError, match="InvokePattern|ValuePattern"):
        getattr(adapter, method)(*args)
    assert case_edit.calls == [] or go_btn.calls == []


def test_fill_fails_if_readback_does_not_match():
    adapter, _, case_edit, _, _ = _fixture()
    case_edit._ignore_set = True
    with pytest.raises(WebView2UiaError, match="read-back mismatch"):
        adapter.fill("list", "new value")


@pytest.mark.parametrize("bad_text", [123, None, "x" * 10_001])
def test_fill_rejects_invalid_text(bad_text):
    adapter, _, case_edit, _, _ = _fixture()
    with pytest.raises(WebView2UiaError):
        adapter.fill("list", bad_text)
    assert case_edit.calls == []


@pytest.mark.skipif(
    sys.platform != "win32" or not os.environ.get("PSOP_WEBVIEW2_TEST_EXE"),
    reason="set PSOP_WEBVIEW2_TEST_EXE to run against a live WebView2 window",
)
def test_live_webview2_fill_against_scratch_folder(tmp_path):
    from psoperator.perception import win32_fields

    proc = subprocess.Popen([os.environ["PSOP_WEBVIEW2_TEST_EXE"]])
    try:
        adapter = None
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            for hwnd in _visible_top_level_windows(proc.pid):
                if win32_fields.read_window_tree(hwnd).class_name == "Tauri Window":
                    adapter = WebView2Uia(hwnd)
                    break
            if adapter is not None:
                break
            time.sleep(0.5)
        assert adapter is not None, "Tauri WebView2 window did not appear"
        scratch = str(tmp_path / "writs")
        digest = adapter.fill("root", scratch)
        assert adapter.read_value("root") == scratch
        assert len(digest) == 64
    finally:
        proc.terminate()


def _visible_top_level_windows(pid: int) -> list[int]:
    import ctypes

    user32 = ctypes.windll.user32
    found: list[int] = []
    cb_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

    def _cb(hwnd, _lparam):
        owner = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and user32.IsWindowVisible(hwnd):
            found.append(hwnd)
        return True

    user32.EnumWindows(cb_type(_cb), 0)
    return found
