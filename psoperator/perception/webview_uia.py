"""Window-scoped UI Automation for WebView2 / Chromium windows (R-303).

Tauri/WebView2 applications render their HTML form inside Chromium child
windows (``Tauri Window`` -> ``WRY_WEBVIEW`` -> ``Chrome_RenderWidgetHostHWND``),
so native Win32 ``EnumChildWindows`` finds zero ``Edit`` controls. Chromium's
UIA provider exposes the DOM controls with their HTML ``id`` as
``automation_id`` in milliseconds, unlike slow native UIA providers
(``docs/windows-probe.md``).

Unlike :class:`~psoperator.perception.a11y.WinAutoA11y`, which walks the whole
desktop, :class:`WebView2Uia` is pinned at construction to one
``(main_hwnd, pid, process_started)`` instance and only ever reads or acts
inside that window's subtree. Mutations require the bound window to own the
foreground, re-resolve the control fresh by ``automation_id``, and use UIA
patterns (``ValuePattern`` / ``InvokePattern``) rather than OS keystrokes;
``fill`` reads the value back before reporting success.
"""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Callable
from dataclasses import dataclass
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


def _optional_value(wrapper: Any) -> str | None:
    try:
        value = wrapper.get_value()
    except (AttributeError, ValueError):
        return None
    return value if isinstance(value, str) else None


def _control_of(wrapper: Any) -> UiaControl:
    info = wrapper.element_info
    r = wrapper.rectangle()
    return UiaControl(
        control_type=str(info.control_type or ""),
        name=str(info.name or ""),
        automation_id=str(info.automation_id or ""),
        rect=(int(r.left), int(r.top), int(r.right), int(r.bottom)),
        enabled=bool(wrapper.is_enabled()),
        value=_optional_value(wrapper),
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
        root = self._root()
        try:
            descendants = list(root.descendants())
        except Exception as exc:
            raise WebView2UiaError("UIA subtree could not be read") from exc
        if len(descendants) > self._max_nodes:
            raise WebView2UiaError(f"UIA subtree exceeds {self._max_nodes} nodes")
        out: list[Any] = []
        for w in descendants:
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
            _control_of(w)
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

    def _require_foreground(self) -> None:
        try:
            foreground = self._foreground_hwnd()
        except Exception as exc:
            raise WebView2UiaError("foreground window could not be read") from exc
        if foreground != self._main_hwnd:
            raise WebView2UiaError("bound window is not the foreground window")

    def read_value(self, automation_id: str) -> str:
        wrapper = self._unique_enabled(automation_id, "Edit")
        value = _optional_value(wrapper)
        if value is None:
            raise WebView2UiaError(f"control {automation_id!r} exposes no string value")
        return value

    def fill(self, automation_id: str, text: str) -> str:
        """Set an Edit's value via UIA and verify the read-back. Returns the
        SHA-256 of ``text`` so receipts need not record the typed content."""
        if type(text) is not str or len(text) > MAX_FILL_CHARS:
            raise WebView2UiaError("text must be a string of at most 10,000 characters")
        self._require_foreground()
        wrapper = self._unique_enabled(automation_id, "Edit")
        try:
            wrapper.set_text(text)
        except Exception as exc:
            raise WebView2UiaError(f"UIA set_text failed on {automation_id!r}") from exc
        if self.read_value(automation_id) != text:
            raise WebView2UiaError(f"post-fill read-back mismatch on {automation_id!r}")
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def click(self, automation_id: str) -> None:
        """Invoke a Button via UIA InvokePattern after a foreground check."""
        self._require_foreground()
        wrapper = self._unique_enabled(automation_id, "Button")
        try:
            wrapper.invoke()
        except Exception as exc:
            raise WebView2UiaError(f"UIA invoke failed on {automation_id!r}") from exc
