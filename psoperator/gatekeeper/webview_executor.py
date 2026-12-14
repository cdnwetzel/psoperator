"""Element-bound WebView2/Chromium UIA executor behind ExecutorService (R-303).

Only constructed inside the executor service after the gatekeeper has admitted
an attested ``webview-<automation_id>`` element. Typed text is never echoed in
the outcome string; unverified COM writes raise ``WebView2UiaError`` with
``unverified=True`` so the caller surfaces ``outcome_unknown`` (exit 3).
"""

from __future__ import annotations

from collections.abc import Callable

from psoperator.perception.webview_snapshot import (
    DEFAULT_ALLOWED_WINDOW_CLASSES,
    MAX_WEBVIEW_AUTOMATION_ID_CHARS,
    resolve_webview_hwnd,
)
from psoperator.perception.webview_uia import WebView2Uia, WebView2UiaError
from psoperator.runtime.actions import Action, ActionKind

ELEMENT_PREFIX = "webview-"
DEFAULT_WEBVIEW_WINDOW_CLASS = "Tauri Window"


def automation_id_of(target_element_id: str | None) -> str | None:
    if not target_element_id or not target_element_id.startswith(ELEMENT_PREFIX):
        return None
    aid = target_element_id[len(ELEMENT_PREFIX) :]
    if not aid or aid != aid.strip() or len(aid) > MAX_WEBVIEW_AUTOMATION_ID_CHARS:
        return None
    return aid


class WebView2UiaExecutor:
    name = "webview-uia"

    def __init__(
        self,
        *,
        window_class: str = DEFAULT_WEBVIEW_WINDOW_CLASS,
        hwnd_resolver: Callable[[str, int | None], int] = resolve_webview_hwnd,
        adapter_factory: Callable[[int], WebView2Uia] = WebView2Uia,
    ) -> None:
        if window_class not in DEFAULT_ALLOWED_WINDOW_CLASSES:
            raise ValueError(f"WebView2 window class {window_class!r} is not allow-listed")
        self._window_class = window_class
        self._hwnd_resolver = hwnd_resolver
        self._adapter_factory = adapter_factory

    def execute(self, action: Action) -> str:
        aid = automation_id_of(action.target_element_id)
        if aid is None:
            raise ValueError("webview-uia requires a webview-<automation_id> target")
        if action.window_handle is None:
            raise ValueError("webview-uia requires a pinned window_handle")
        hwnd = self._hwnd_resolver(self._window_class, action.window_handle)
        adapter = self._adapter_factory(hwnd)
        if action.kind is ActionKind.TYPE and action.text is not None:
            adapter.fill(aid, action.text)
            return f"webview-uia filled {aid} ({len(action.text)} chars)"
        if action.kind is ActionKind.CLICK:
            adapter.click(aid)
            return f"webview-uia clicked {aid}"
        raise WebView2UiaError(f"unsupported WebView2 action {action.kind.value!r}")
