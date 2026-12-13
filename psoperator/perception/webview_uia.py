"""Window-scoped UI Automation for WebView2 / Chromium windows (R-303).

WebView2/Tauri renders HTML inside Chromium HWNDs (zero Win32 ``Edit`` controls);
Chromium UIA exposes DOM controls by HTML ``id``. Unlike whole-desktop
:class:`WinAutoA11y`, :class:`WebView2Uia` pins one ``(main_hwnd, pid, process_started)``.
Mutations require the foreground, re-resolve a unique enabled control, and call
UIA patterns directly (never logged by pywinauto); ``fill`` verifies read-back.
"""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from itertools import islice
from typing import Any

from psoperator.perception.win32_fields import process_of

MAX_WEBVIEW_NODES = 500
MAX_A11Y_DEPTH = 64
MAX_FILL_CHARS = 10_000


class WebView2UiaError(RuntimeError):
    """Verification or write failure. ``unverified=True`` means a COM write may
    already have landed and the caller must treat the outcome as unknown."""

    def __init__(self, message: str = "", *, unverified: bool = False) -> None:
        super().__init__(message)
        self.unverified = unverified


@dataclass(frozen=True)
class UiaControl:
    control_type: str
    name: str
    automation_id: str
    rect: tuple[int, int, int, int]  # left, top, right, bottom (screen px)
    enabled: bool
    value: str | None = None


def _foreground_hwnd() -> int:
    if not hasattr(ctypes, "WinDLL"):
        raise WebView2UiaError("foreground check requires Windows")
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.GetForegroundWindow.argtypes = []
    user32.GetForegroundWindow.restype = wintypes.HWND
    return int(user32.GetForegroundWindow() or 0)


def _pywinauto() -> Any:
    try:
        import pywinauto
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("pywinauto not installed") from e
    return pywinauto


def _default_root(hwnd: int) -> Any:
    return _pywinauto().Desktop(backend="uia").window(handle=hwnd)


def _pattern(wrapper: Any, name: str) -> Any:
    try:
        return _pywinauto().uia_defines.get_elem_interface(wrapper.element_info.element, name)
    except Exception as exc:
        raise WebView2UiaError(f"control does not support UIA {name}Pattern") from exc


def _subtree(root: Any, max_nodes: int) -> list[Any]:
    """Bounded DFS (max_nodes + 1 pulls globally); depth/read errors fail closed."""
    out: list[Any] = []
    stack: list[tuple[Any, int]] = [(root, 1)]
    pulled = 0
    while stack:
        node, depth = stack.pop()
        try:
            if depth > MAX_A11Y_DEPTH:
                raise WebView2UiaError(f"UIA subtree exceeds maximum depth {MAX_A11Y_DEPTH}")
            limit = 1 if depth == MAX_A11Y_DEPTH else (max_nodes + 1) - pulled
            if limit <= 0:
                raise WebView2UiaError(f"UIA subtree exceeds {max_nodes} nodes")
            children = list(islice(node.iter_children(), limit))
            pulled += len(children)
            if pulled > max_nodes:
                raise WebView2UiaError(f"UIA subtree exceeds {max_nodes} nodes")
        except WebView2UiaError:
            raise
        except Exception as exc:
            raise WebView2UiaError("UIA child enumeration failed") from exc
        if node is not root:
            out.append(node)
        for child in reversed(children):
            stack.append((child, depth + 1))
    return out


def _control_of(
    wrapper: Any, pattern_getter: Callable[[Any, str], Any], *, include_values: bool = True
) -> UiaControl:
    try:
        info, r = wrapper.element_info, wrapper.rectangle()
        ctype, name, aid = (
            str(info.control_type or ""),
            str(info.name or ""),
            str(info.automation_id or ""),
        )
        rect, enabled = (
            (int(r.left), int(r.top), int(r.right), int(r.bottom)),
            bool(wrapper.is_enabled()),
        )
    except Exception as exc:
        raise WebView2UiaError("UIA control properties could not be read") from exc
    value = None
    if include_values:
        try:
            raw = pattern_getter(wrapper, "Value").CurrentValue
            value = raw if isinstance(raw, str) else None
        except Exception:
            value = None
    return UiaControl(ctype, name, aid, rect, enabled, value)


class WebView2Uia:
    """One WebView2 top-level window, pinned by HWND and process instance."""

    def __init__(
        self,
        main_hwnd: int,
        *,
        root_factory: Callable[[int], Any] = _default_root,
        foreground_hwnd: Callable[[], int] = _foreground_hwnd,
        process_of_fn: Callable[[int], tuple[int, int, str]] = process_of,
        pattern_getter: Callable[[Any, str], Any] = _pattern,
        max_nodes: int = MAX_WEBVIEW_NODES,
    ) -> None:
        if type(main_hwnd) is not int or main_hwnd <= 0:
            raise ValueError("main_hwnd must be a positive integer")
        if type(max_nodes) is not int or max_nodes < 1:
            raise ValueError("max_nodes must be an integer >= 1")
        self._main_hwnd = main_hwnd
        self._root_factory = root_factory
        self._foreground_hwnd = foreground_hwnd
        self._process_of = process_of_fn
        self._pattern_getter = pattern_getter
        self._max_nodes = max_nodes
        self._instance = self._process_of(main_hwnd)

    def _verify_instance(self) -> None:
        try:
            current = self._process_of(self._main_hwnd)
        except Exception as exc:
            raise WebView2UiaError("bound window is gone") from exc
        if current != self._instance:
            raise WebView2UiaError("bound window belongs to a different process instance")

    def _root(self) -> Any:
        self._verify_instance()
        try:
            return self._root_factory(self._main_hwnd)
        except Exception as exc:
            raise WebView2UiaError("UIA root could not be opened") from exc

    def _matches(
        self, *, automation_id: str | None = None, control_type: str | None = None
    ) -> list[Any]:
        out: list[Any] = []
        for w in _subtree(self._root(), self._max_nodes):
            try:
                info = w.element_info
                if automation_id is not None and str(info.automation_id or "") != automation_id:
                    continue
                if control_type is not None and str(info.control_type or "") != control_type:
                    continue
            except Exception as exc:
                raise WebView2UiaError("UIA control identity could not be read") from exc
            out.append(w)
        return out

    def controls(
        self,
        *,
        automation_id: str | None = None,
        control_type: str | None = None,
        include_values: bool = True,
    ) -> list[UiaControl]:
        return [
            _control_of(w, self._pattern_getter, include_values=include_values)
            for w in self._matches(automation_id=automation_id, control_type=control_type)
        ]

    def _unique_enabled(self, automation_id: str, control_type: str) -> Any:
        if type(automation_id) is not str or not automation_id:
            raise WebView2UiaError("automation_id must be a non-empty string")
        matches = self._matches(automation_id=automation_id, control_type=control_type)
        if len(matches) != 1:
            raise WebView2UiaError(
                f"expected 1 {control_type} with automation_id={automation_id!r}, "
                f"got {len(matches)}"
            )
        wrapper = matches[0]
        try:
            enabled = bool(wrapper.is_enabled())
        except Exception as exc:
            raise WebView2UiaError(f"control {automation_id!r} state unreadable") from exc
        if not enabled:
            raise WebView2UiaError(f"control {automation_id!r} is disabled")
        return wrapper

    def _verify_ready(self) -> None:
        self._verify_instance()
        try:
            foreground = self._foreground_hwnd()
        except Exception as exc:
            raise WebView2UiaError("foreground window could not be read") from exc
        if foreground != self._main_hwnd:
            raise WebView2UiaError("bound window is not the foreground window")

    def read_value(self, automation_id: str) -> str:
        wrapper = self._unique_enabled(automation_id, "Edit")
        try:
            value = self._pattern_getter(wrapper, "Value").CurrentValue
        except Exception as exc:
            raise WebView2UiaError(f"control {automation_id!r} value unreadable") from exc
        if not isinstance(value, str):
            raise WebView2UiaError(f"control {automation_id!r} exposes no string value")
        return value

    def fill(self, automation_id: str, text: str) -> str:
        """Set an Edit via UIA, verify the read-back, and return only its SHA-256."""
        if type(text) is not str or len(text) > MAX_FILL_CHARS:
            raise WebView2UiaError("text must be a string of at most 10,000 characters")
        self._verify_ready()
        wrapper = self._unique_enabled(automation_id, "Edit")
        value_pattern = self._pattern_getter(wrapper, "Value")
        self._verify_ready()  # re-check right before the COM write
        try:
            value_pattern.SetValue(text)
        except Exception as exc:
            raise WebView2UiaError(
                f"UIA ValuePattern.SetValue failed on {automation_id!r}", unverified=True
            ) from exc
        try:
            read_back = self.read_value(automation_id)
        except Exception as exc:
            raise WebView2UiaError(
                f"post-fill read-back failed on {automation_id!r}", unverified=True
            ) from exc
        if read_back != text:
            raise WebView2UiaError(
                f"post-fill read-back mismatch on {automation_id!r}", unverified=True
            )
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def click(self, automation_id: str) -> None:
        """Invoke a Button via UIA InvokePattern after a foreground check."""
        self._verify_ready()
        wrapper = self._unique_enabled(automation_id, "Button")
        invoke_pattern = self._pattern_getter(wrapper, "Invoke")
        self._verify_ready()
        try:
            invoke_pattern.Invoke()
        except Exception as exc:
            raise WebView2UiaError(
                f"UIA InvokePattern.Invoke failed on {automation_id!r}", unverified=True
            ) from exc
