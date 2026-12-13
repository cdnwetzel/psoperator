"""Build frame-bound PerceptionSnapshots from a pinned WebView2/Chromium window.

Used by the observer service (which owns the R-203 signing key) so a WebView2
journey step can be admitted by GatekeeperService against signed DOM evidence
instead of an unsigned bridge-local capture. Only an allowed, foreground,
visible, unowned top-level window is observed; field values and non-interactive
DOM text are never read or copied into element labels.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from ctypes import wintypes
from typing import Any

from psoperator.common.schema import (
    MAX_CONTROL_TYPE_CHARS,
    MAX_SNAPSHOT_ELEMENTS,
    PerceptionSnapshot,
    UIElementRef,
)
from psoperator.perception.capture import Frame
from psoperator.perception.webview_uia import WebView2Uia, WebView2UiaError

MAX_WINDOW_CLASS_CHARS = 256
MAX_WEBVIEW_AUTOMATION_ID_CHARS = 120
MAX_WEBVIEW_LABEL_CHARS = 128
DEFAULT_ALLOWED_WINDOW_CLASSES = frozenset({"Tauri Window"})
INTERACTIVE_CONTROL_TYPES = frozenset(
    {
        "Edit",
        "Button",
        "Hyperlink",
        "CheckBox",
        "RadioButton",
        "ComboBox",
        "List",
        "Tab",
        "MenuItem",
    }
)


def _user32() -> Any:
    if not hasattr(ctypes, "WinDLL"):
        raise WebView2UiaError("WebView2 window lookup requires Windows")
    u32 = ctypes.WinDLL("user32", use_last_error=True)
    hwnd, uint, b, i = wintypes.HWND, wintypes.UINT, wintypes.BOOL, ctypes.c_int
    for name, args, ret in (
        ("IsWindowVisible", [hwnd], b),
        ("GetWindow", [hwnd, uint], hwnd),
        ("GetAncestor", [hwnd, uint], hwnd),
        ("GetForegroundWindow", [], hwnd),
        ("GetClassNameW", [hwnd, wintypes.LPWSTR, i], i),
        ("EnumWindows", [ctypes.c_void_p, wintypes.LPARAM], b),
    ):
        fn = getattr(u32, name)
        fn.argtypes, fn.restype = args, ret
    return u32


def _class_of(u32: Any, handle: int) -> str:
    buf = ctypes.create_unicode_buffer(MAX_WINDOW_CLASS_CHARS + 1)
    if not u32.GetClassNameW(handle, buf, len(buf)):
        raise WebView2UiaError("window class could not be read")
    return buf.value


def _check_target(u32: Any, handle: int, window_class: str) -> None:
    if (
        _class_of(u32, handle) != window_class
        or not u32.IsWindowVisible(handle)
        or u32.GetWindow(handle, 4)
        or u32.GetAncestor(handle, 2) != handle
        or u32.GetForegroundWindow() != handle
    ):
        raise WebView2UiaError(f"WebView2 target is not the foreground {window_class!r} window")


def resolve_webview_hwnd(window_class: str, hwnd: int | None = None, *, u32: Any = None) -> int:
    """Resolve one foreground, visible, unowned top-level window of ``window_class``."""
    if not window_class or len(window_class) > MAX_WINDOW_CLASS_CHARS:
        raise WebView2UiaError("invalid WebView2 window class")
    u32 = _user32() if u32 is None else u32
    if hwnd is not None:
        if type(hwnd) is not int or hwnd <= 0:
            raise WebView2UiaError("invalid WebView2 hwnd")
        _check_target(u32, hwnd, window_class)
        return hwnd

    found: list[int] = []
    cb_type = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
        wintypes.BOOL, wintypes.HWND, wintypes.LPARAM
    )

    def _cb(handle, _lparam):
        if not u32.IsWindowVisible(handle) or u32.GetWindow(handle, 4):
            return True
        try:
            if _class_of(u32, int(handle)) == window_class:
                found.append(int(handle))
        except WebView2UiaError:
            return True
        return True

    if not u32.EnumWindows(cb_type(_cb), 0):
        raise WebView2UiaError("EnumWindows failed")
    if len(found) != 1:
        raise WebView2UiaError(
            f"expected 1 visible unowned {window_class!r} window, found {len(found)}"
        )
    _check_target(u32, found[0], window_class)
    return found[0]


class WebView2SnapshotBuilder:
    """Map an allow-listed, foreground WebView2 window's interactive controls onto one frame."""

    def __init__(
        self,
        *,
        adapter_factory: Callable[[int], WebView2Uia] = WebView2Uia,
        hwnd_resolver: Callable[[str, int | None], int] = resolve_webview_hwnd,
        max_elements: int = MAX_SNAPSHOT_ELEMENTS,
        allowed_window_classes: frozenset[str] = DEFAULT_ALLOWED_WINDOW_CLASSES,
    ) -> None:
        if not 1 <= max_elements <= MAX_SNAPSHOT_ELEMENTS:
            raise ValueError(f"max_elements must be between 1 and {MAX_SNAPSHOT_ELEMENTS}")
        self._adapter_factory = adapter_factory
        self._hwnd_resolver = hwnd_resolver
        self._max_elements = max_elements
        self._allowed_window_classes = allowed_window_classes

    def build(
        self, frame: Frame, *, window_class: str, hwnd: int | None = None
    ) -> PerceptionSnapshot:
        if window_class not in self._allowed_window_classes:
            raise WebView2UiaError(f"WebView2 window class {window_class!r} is not allow-listed")
        target_hwnd = self._hwnd_resolver(window_class, hwnd)
        adapter = self._adapter_factory(target_hwnd)
        elements: list[UIElementRef] = []
        seen: set[str] = set()
        for control in adapter.controls(include_values=False):
            if control.control_type not in INTERACTIVE_CONTROL_TYPES:
                continue
            aid = control.automation_id
            if not aid:
                continue
            if aid != aid.strip() or len(aid) > MAX_WEBVIEW_AUTOMATION_ID_CHARS:
                raise WebView2UiaError(f"invalid WebView2 automation_id {aid!r}")
            element_id = f"webview-{aid}"
            if element_id in seen:
                raise WebView2UiaError(f"duplicate WebView2 automation_id {aid!r}")
            seen.add(element_id)
            left, top, right, bottom = control.rect
            width, height = right - left, bottom - top
            if width <= 0 or height <= 0:
                continue
            elements.append(
                UIElementRef(
                    element_id=element_id,
                    frame_id=frame.frame_id,
                    label=control.name[:MAX_WEBVIEW_LABEL_CHARS],
                    bbox=(left, top, width, height),
                    control_type=control.control_type[:MAX_CONTROL_TYPE_CHARS],
                    source="a11y",
                )
            )
            if len(elements) > self._max_elements:
                raise WebView2UiaError("WebView2 snapshot exceeds max_elements")
        return PerceptionSnapshot(
            frame_id=frame.frame_id,
            captured_at=frame.captured_at,
            frame_hash=frame.sha256,
            screen_size=frame.image.size,
            elements=tuple(elements),
        )
