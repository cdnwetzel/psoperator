"""Window-scoped UI Automation for WebView2 / Chromium windows (R-303).

WebView2/Tauri renders HTML forms inside Chromium child HWNDs, so Win32
``EnumChildWindows`` sees zero ``Edit`` controls. Chromium's UIA provider
exposes the DOM controls by HTML ``id`` (``automation_id``) in milliseconds.

Unlike :class:`WinAutoA11y` (whole-desktop walk), :class:`WebView2Uia` is
pinned to one ``(main_hwnd, pid, process_started)`` instance. Mutations require
the foreground, re-resolve a unique enabled control, and call UIA
``ValuePattern`` / ``InvokePattern`` directly (never logged by pywinauto);
``fill`` verifies the read-back.
"""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from itertools import islice
from typing import Any

from psoperator.perception.win32_fields import process_of

MAX_WEBVIEW_NODES = 500
MAX_FILL_CHARS = 10_000


class WebView2UiaError(RuntimeError):
    """The bound window or control could not be verified; nothing was acted on."""


@dataclass(frozen=True)
class UiaControl:
    control_type: str
    name: str
    automation_id: str
    rect: tuple[int, int, int, int]  # left, top, right, bottom (screen px)
    enabled: bool
    value: str | None = None


def _foreground_hwnd() -> int:
    return int(ctypes.windll.user32.GetForegroundWindow())


def _default_root(hwnd: int) -> Any:
    try:
        from pywinauto import Desktop
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("pywinauto not installed") from e
    return Desktop(backend="uia").window(handle=hwnd)


def _pattern(wrapper: Any, name: str) -> Any:
    try:
        from pywinauto import uia_defines
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("pywinauto not installed") from e
    try:
        return uia_defines.get_elem_interface(wrapper.element_info.element, name)
    except Exception as exc:
        raise WebView2UiaError(f"control does not support UIA {name}Pattern") from exc


def _subtree(root: Any, max_nodes: int) -> list[Any]:
    """Bounded depth-first walk: never visits more than max_nodes + 1 nodes.

    Truncation by depth or an unreadable child list refuses closed: silently
    skipping a subtree could hide a duplicate automation_id from uniqueness.
    """
    out: list[Any] = []
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > 64:
            raise WebView2UiaError("UIA subtree exceeds maximum depth 64")
        if node is not root:
            out.append(node)
            if len(out) > max_nodes:
                raise WebView2UiaError(f"UIA subtree exceeds {max_nodes} nodes")
        try:
            children = list(islice(node.iter_children(), max_nodes + 1))
        except Exception as exc:
            raise WebView2UiaError("UIA child enumeration failed") from exc
        for child in reversed(children):
            stack.append((child, depth + 1))
    return out


def _control_of(wrapper: Any, pattern_getter: Callable[[Any, str], Any]) -> UiaControl:
    info = wrapper.element_info
    r = wrapper.rectangle()
    value: str | None = None
    try:
        raw = pattern_getter(wrapper, "Value").CurrentValue
        value = raw if isinstance(raw, str) else None
    except WebView2UiaError:
        value = None
    return UiaControl(
        control_type=str(info.control_type or ""),
        name=str(info.name or ""),
        automation_id=str(info.automation_id or ""),
        rect=(int(r.left), int(r.top), int(r.right), int(r.bottom)),
        enabled=bool(wrapper.is_enabled()),
        value=value,
    )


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
        if max_nodes < 1:
            raise ValueError("max_nodes must be >= 1")
        self._main_hwnd = main_hwnd
        self._root_factory = root_factory
        self._foreground_hwnd = foreground_hwnd
        self._process_of = process_of_fn
        self._pattern_getter = pattern_getter
        self._max_nodes = max_nodes
        self._instance = self._process_of(main_hwnd)

    def _root(self) -> Any:
        try:
            current = self._process_of(self._main_hwnd)
        except Exception as exc:
            raise WebView2UiaError("bound window is gone") from exc
        if current != self._instance:
            raise WebView2UiaError("bound window belongs to a different process instance")
        return self._root_factory(self._main_hwnd)

    def _matches(
        self, *, automation_id: str | None = None, control_type: str | None = None
    ) -> list[Any]:
        out: list[Any] = []
        for w in _subtree(self._root(), self._max_nodes):
            info = w.element_info
            if automation_id is not None and str(info.automation_id or "") != automation_id:
                continue
            if control_type is not None and str(info.control_type or "") != control_type:
                continue
            out.append(w)
        return out

    def controls(
        self, *, automation_id: str | None = None, control_type: str | None = None
    ) -> list[UiaControl]:
        return [
            _control_of(w, self._pattern_getter)
            for w in self._matches(automation_id=automation_id, control_type=control_type)
        ]

    def _unique_enabled(self, automation_id: str, control_type: str) -> Any:
        if not automation_id:
            raise WebView2UiaError("automation_id must be non-empty")
        matches = self._matches(automation_id=automation_id, control_type=control_type)
        if len(matches) != 1:
            raise WebView2UiaError(
                f"expected 1 {control_type} with automation_id={automation_id!r}, "
                f"got {len(matches)}"
            )
        wrapper = matches[0]
        if not wrapper.is_enabled():
            raise WebView2UiaError(f"control {automation_id!r} is disabled")
        return wrapper

    def _verify_ready(self) -> None:
        try:
            current = self._process_of(self._main_hwnd)
        except Exception as exc:
            raise WebView2UiaError("bound window is gone") from exc
        if current != self._instance:
            raise WebView2UiaError("bound window belongs to a different process instance")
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
        except WebView2UiaError:
            value = None
        if not isinstance(value, str):
            raise WebView2UiaError(f"control {automation_id!r} exposes no string value")
        return value

    def fill(self, automation_id: str, text: str) -> str:
        """Set an Edit's value via UIA and verify the read-back. Returns the
        SHA-256 of ``text`` so receipts need not record the typed content."""
        if type(text) is not str or len(text) > MAX_FILL_CHARS:
            raise WebView2UiaError("text must be a string of at most 10,000 characters")
        self._verify_ready()
        wrapper = self._unique_enabled(automation_id, "Edit")
        value_pattern = self._pattern_getter(wrapper, "Value")
        # Re-check immediately before the COM write: subtree resolution can
        # yield long enough for a notification or HWND reuse to intervene.
        self._verify_ready()
        try:
            value_pattern.SetValue(text)
        except Exception as exc:
            raise WebView2UiaError(
                f"UIA ValuePattern.SetValue failed on {automation_id!r}"
            ) from exc
        if self.read_value(automation_id) != text:
            raise WebView2UiaError(f"post-fill read-back mismatch on {automation_id!r}")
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
            raise WebView2UiaError(f"UIA InvokePattern.Invoke failed on {automation_id!r}") from exc
