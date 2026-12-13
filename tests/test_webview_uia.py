"""R-303 window-scoped WebView2 UIA provider: pinning, foreground gate, read-back."""

from __future__ import annotations

import ctypes
import hashlib
import os
import subprocess
import sys
import time
from ctypes import wintypes
from types import SimpleNamespace

import pytest

from psoperator.perception.webview_uia import WebView2Uia, WebView2UiaError
from psoperator.perception.win32_fields import user32_api

_LIVE_EXE = os.environ.get("PSOP_WEBVIEW2_TEST_EXE")


def _fake_pattern(wrapper, name):
    if wrapper.element_info.control_type != ("Edit" if name == "Value" else "Button"):
        raise WebView2UiaError("pattern unsupported")
    if name == "Value":

        def set_value(text):
            wrapper.calls.append(("SetValue", text))
            if wrapper._raise_com:
                raise RuntimeError("COM SetValue failed")
            if not wrapper._ignore_set:
                wrapper._value = text

        return SimpleNamespace(CurrentValue=wrapper._value, SetValue=set_value)

    def invoke():
        wrapper.calls.append(("Invoke",))
        if wrapper._raise_com:
            raise RuntimeError("COM Invoke failed")

    return SimpleNamespace(Invoke=invoke)


class _FakeWrapper:
    def __init__(
        self, control_type, automation_id="", name="", value="", enabled=True, children=()
    ):
        self.element_info = SimpleNamespace(
            control_type=control_type, automation_id=automation_id, name=name, element=object()
        )
        self._enabled = enabled
        self._value = value
        self._children = list(children)
        self._ignore_set = self._raise_com = False
        self.calls = []

    def rectangle(self):
        return SimpleNamespace(left=10, top=20, right=110, bottom=50)

    def is_enabled(self):
        return self._enabled

    def iter_children(self):
        return iter(self._children)


def _make(root, state=None, **kw):
    state = state or {"fg": 0x100, "instance": (4242, 77, "app.exe")}
    opts = {
        "root_factory": lambda h: root() if callable(root) else root,
        "foreground_hwnd": lambda: state["fg"],
        "process_of_fn": lambda h: state["instance"],
        "pattern_getter": _fake_pattern,
    }
    return WebView2Uia(0x100, **(opts | kw))


def _fixture():
    state = {"fg": 0x100, "instance": (4242, 77, "app.exe"), "children": []}
    edits = [
        _FakeWrapper("Edit", "list", "Items", "old"),
        _FakeWrapper("Edit", "root", "Folder", r"C:\example\old"),
    ]
    state["children"] = [*edits, _FakeWrapper("Button", "go", "Go")]
    adapter = _make(lambda: _FakeWrapper("Window", children=state["children"]), state)
    return adapter, state, *edits, state["children"][2]


@pytest.mark.parametrize("bad", [0, -1, True, "0x100"])
def test_construction_rejects_bad_handles(bad):
    for kw in ({"main_hwnd": bad}, {"main_hwnd": 1, "max_nodes": True}):
        with pytest.raises(ValueError):
            WebView2Uia(process_of_fn=lambda h: (1, 1, "x"), **kw)


def test_controls_filters_and_reads_values():
    adapter, _, _, _, _ = _fixture()
    edits = adapter.controls(control_type="Edit")
    assert [(c.automation_id, c.value, c.rect) for c in edits] == [
        ("list", "old", (10, 20, 110, 50)),
        ("root", r"C:\example\old", (10, 20, 110, 50)),
    ]
    go = adapter.controls(automation_id="go")
    assert len(go) == 1 and go[0].value is None and go[0].enabled


def test_process_instance_is_pinned_before_read_or_write():
    adapter, state, case_edit, _, _ = _fixture()
    state["instance"] = (9999, 88, "app.exe")  # HWND reused by a new process
    for call in (adapter.controls, lambda: adapter.fill("list", "x")):
        with pytest.raises(WebView2UiaError, match="different process instance"):
            call()
    assert case_edit.calls == []


@pytest.mark.parametrize(
    "mode, expected",
    [
        ("wide", "exceeds 5 nodes"),
        ("error", "child enumeration failed"),
        ("depth", "maximum depth 64"),
    ],
)
def test_subtree_fails_closed_on_budget_child_error_and_depth(mode, expected):
    pulls = []

    class _Custom(_FakeWrapper):
        def iter_children(self):
            if mode == "error":
                raise RuntimeError("COM tree walk failed")
            for i in range(10_000):
                pulls.append(i)
                yield _FakeWrapper("Pane", str(i))

    node = _Custom("Window")
    if mode == "depth":
        for _ in range(65):
            node = _FakeWrapper("Pane", children=[node])
    with pytest.raises(WebView2UiaError, match=expected):
        _make(node, **({"max_nodes": 5} if mode == "wide" else {})).controls()
    if mode == "wide":
        assert len(pulls) == 6


@pytest.mark.parametrize(
    "mode, expected", [("clear", "got 0"), ("dup", "got 2"), ("off", "is disabled")]
)
def test_fill_refuses_missing_duplicate_or_disabled_controls(mode, expected):
    adapter, state, case_edit, _, _ = _fixture()
    if mode == "clear":
        state["children"].clear()
    elif mode == "dup":
        state["children"].append(_FakeWrapper("Edit", "list"))
    else:
        state["children"][0]._enabled = False
    with pytest.raises(WebView2UiaError, match=expected):
        adapter.fill("list", "ITEM-001 VALUE-002")
    assert case_edit.calls == []


@pytest.mark.parametrize("fg_seq", [[0x999], [0x100, 0x999]], ids=["backgrounded", "focus-lost"])
@pytest.mark.parametrize(
    "method, args, target", [("fill", ("list", "x"), 0), ("click", ("go",), 2)]
)
def test_foreground_enforced_before_and_during_resolution(method, args, target, fg_seq):
    adapter, state, _, _, _ = _fixture()
    reads = iter(fg_seq)
    adapter._foreground_hwnd = lambda: next(reads, 0x999)
    with pytest.raises(WebView2UiaError, match="not the foreground window"):
        getattr(adapter, method)(*args)
    assert state["children"][target].calls == []


def test_fill_sets_value_verifies_readback_and_returns_hash():
    adapter, _, case_edit, _, go_btn = _fixture()
    digest = adapter.fill("list", "ITEM-001 VALUE-002")
    assert digest == hashlib.sha256(b"ITEM-001 VALUE-002").hexdigest()
    assert case_edit.calls == [("SetValue", "ITEM-001 VALUE-002")]
    adapter.click("go")
    assert go_btn.calls == [("Invoke",)]


@pytest.mark.parametrize(
    "method, args, target, pattern",
    [("fill", ("list", "x"), 0, "SetValue failed"), ("click", ("go",), 2, "Invoke failed")],
)
def test_com_pattern_failures_propagate_as_webview_errors(method, args, target, pattern):
    adapter, state, _, _, _ = _fixture()
    state["children"][target]._raise_com = True
    with pytest.raises(WebView2UiaError, match=pattern) as excinfo:
        getattr(adapter, method)(*args)
    assert excinfo.value.unverified is True
    assert [len(c.calls) for c in state["children"]] == [1 if i == target else 0 for i in range(3)]


def test_read_value_and_fill_edge_cases():
    adapter, state, case_edit, _, _ = _fixture()

    class _StaleValue:
        @property
        def CurrentValue(self):
            raise RuntimeError("stale COM element")

    adapter._pattern_getter = lambda w, name: _StaleValue()
    with pytest.raises(WebView2UiaError, match="value unreadable") as excinfo:
        adapter.read_value("list")
    assert excinfo.value.unverified is False and state["children"][0].calls == []
    adapter, _, case_edit, _, _ = _fixture()
    adapter._root_factory = lambda h: (_ for _ in ()).throw(RuntimeError("COM open failed"))
    with pytest.raises(WebView2UiaError, match="root could not be opened") as excinfo:
        adapter.controls()
    assert excinfo.value.unverified is False
    adapter, _, case_edit, _, _ = _fixture()
    case_edit._ignore_set = True
    with pytest.raises(WebView2UiaError, match="read-back mismatch") as excinfo:
        adapter.fill("list", "new value")
    assert excinfo.value.unverified is True
    for bad_text in (123, None, "x" * 10_001):
        adapter, _, case_edit, _, _ = _fixture()
        with pytest.raises(WebView2UiaError) as excinfo:
            adapter.fill("list", bad_text)
        assert excinfo.value.unverified is False and case_edit.calls == []


@pytest.mark.skipif(sys.platform != "win32" or not _LIVE_EXE, reason="set PSOP_WEBVIEW2_TEST_EXE")
def test_live_webview2_fill_against_scratch_folder(tmp_path):
    from psoperator.perception import win32_fields

    proc = subprocess.Popen([_LIVE_EXE])
    try:
        adapter, deadline = None, time.monotonic() + 20
        while adapter is None and time.monotonic() < deadline:
            adapter = next(
                (
                    WebView2Uia(h)
                    for h in _visible_top_level_windows(proc.pid)
                    if win32_fields.read_window_tree(h).class_name == "Tauri Window"
                ),
                None,
            )
            if adapter is None:
                time.sleep(0.5)
        assert adapter is not None, "Tauri WebView2 window did not appear"
        scratch = str(tmp_path / "scratch")
        digest = adapter.fill("root", scratch)
        assert adapter.read_value("root") == scratch and len(digest) == 64
    finally:
        proc.terminate()


def _visible_top_level_windows(pid: int) -> list[int]:
    user32, found = user32_api(), []

    def _cb(hwnd, _lparam):
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and user32.IsWindowVisible(hwnd):
            found.append(int(hwnd or 0))
        return True

    cb = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)(_cb)
    user32.EnumWindows(cb, 0)
    return found
