"""Single-step ``dx verify-gui --journey`` bridge for WebView2 windows (R-303).

``psoperator journey-step --webview-window-class "Tauri Window"`` observes one
WebView2 top-level window (frame hash + UIA controls) and dispatches
``fill_uia`` / ``click_uia`` / ``assert_env`` through :class:`WebView2Uia`,
which enforces the foreground/process checks and direct COM patterns.
"""

from __future__ import annotations

import base64
import ctypes
import io
import json
import os
from collections.abc import Callable, Mapping
from ctypes import wintypes
from typing import Any

from psoperator.perception.capture import MSSCapture
from psoperator.perception.webview_uia import WebView2Uia, WebView2UiaError

EXIT_FAILED = 1


def find_visible_window_by_class(class_name: str) -> int:
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
    found: list[int] = []
    cb_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(hwnd, _lparam):
        buf = ctypes.create_unicode_buffer(128)
        user32.GetClassNameW(hwnd, buf, 128)
        if (
            buf.value == class_name
            and user32.IsWindowVisible(hwnd)
            and not user32.GetWindow(hwnd, 4)
        ):
            found.append(int(hwnd or 0))
        return True

    user32.EnumWindows(cb_type(_cb), 0)
    if len(found) != 1:
        raise WebView2UiaError(
            f"expected 1 visible unowned {class_name!r} window, found {len(found)}"
        )
    return found[0]


def _reply(payload: dict[str, Any], code: int = 0) -> int:
    print(json.dumps(payload))
    return code


def run_webview_journey_step(
    raw_request: str,
    *,
    window_class: str = "Tauri Window",
    hwnd: int | None = None,
    adapter_factory: Callable[[int], WebView2Uia] = WebView2Uia,
    capture_factory: Callable[[], Any] = lambda: MSSCapture(monitor=1),
    env: Mapping[str, str] | None = None,
) -> int:
    env = os.environ if env is None else env
    try:
        payload = json.loads(raw_request)
    except ValueError as exc:
        return _reply({"error": f"invalid JSON: {exc}"}, EXIT_FAILED)
    if not isinstance(payload, dict):
        return _reply({"error": "request must be a JSON object"}, EXIT_FAILED)

    try:
        target_hwnd = hwnd if hwnd is not None else find_visible_window_by_class(window_class)
        adapter = adapter_factory(target_hwnd)
    except Exception as exc:
        return _reply({"error": f"webview_bind_failed: {exc}"}, EXIT_FAILED)

    op = payload.get("op")
    if op == "observe":
        try:
            controls = [
                {
                    "automation_id": c.automation_id,
                    "control_type": c.control_type,
                    "name": c.name,
                    "value": c.value,
                    "enabled": c.enabled,
                }
                for c in adapter.controls()
            ]
            frame = capture_factory().grab()
            buf = io.BytesIO()
            frame.image.save(buf, format="PNG")
            return _reply(
                {
                    "state": {
                        "frame_id": frame.frame_id,
                        "window_handle": target_hwnd,
                        "controls": controls,
                    },
                    "frame_png_b64": base64.b64encode(buf.getvalue()).decode("ascii"),
                    "observer": {"frame_hash": frame.sha256},
                }
            )
        except Exception as exc:
            return _reply({"error": f"webview_observe_failed: {exc}"}, EXIT_FAILED)

    if op != "act":
        return _reply({"decision": "refused", "reason_code": "unsupported_op"}, EXIT_FAILED)

    action = payload.get("action")
    if not isinstance(action, dict) or not isinstance(action.get("kind"), str):
        return _reply({"decision": "refused", "reason_code": "invalid_action"}, EXIT_FAILED)
    kind = action["kind"]

    if kind == "assert_env":
        name, expected = action.get("name"), action.get("equals")
        if not isinstance(name, str) or not isinstance(expected, str) or not name:
            return _reply({"decision": "refused", "reason_code": "invalid_assert_env"}, EXIT_FAILED)
        if env.get(name) != expected:
            return _reply(
                {"decision": "refused", "reason_code": "sandbox_env_mismatch"}, EXIT_FAILED
            )
        return _reply({"decision": "approved", "reason_code": "env_verified"})

    control = action.get("control")
    aid = control.get("automation_id") if isinstance(control, dict) else None
    if not isinstance(aid, str) or not aid:
        return _reply({"decision": "refused", "reason_code": "missing_automation_id"}, EXIT_FAILED)
    expected_hwnd = payload.get("expected_window_handle")
    if expected_hwnd is not None and expected_hwnd != target_hwnd:
        return _reply({"decision": "refused", "reason_code": "window_changed"}, EXIT_FAILED)

    try:
        if kind == "fill_uia":
            text = action.get("text")
            if not isinstance(text, str):
                return _reply(
                    {"decision": "refused", "reason_code": "invalid_fill_text"}, EXIT_FAILED
                )
            adapter.fill(aid, text)
            for cond in payload.get("postconditions") or []:
                check = cond.get("control_value_equals") if isinstance(cond, dict) else None
                if isinstance(check, dict) and adapter.read_value(
                    str(check.get("automation_id"))
                ) != check.get("text"):
                    return _reply(
                        {"decision": "outcome_unknown", "reason_code": "postcondition-unverified"},
                        EXIT_FAILED,
                    )
            return _reply({"decision": "approved", "reason_code": "webview_uia_fill"})
        if kind == "click_uia":
            adapter.click(aid)
            return _reply({"decision": "approved", "reason_code": "webview_uia_invoke"})
        return _reply(
            {"decision": "refused", "reason_code": f"unsupported_webview_action:{kind}"},
            EXIT_FAILED,
        )
    except WebView2UiaError as exc:
        # SetValue/read-back failures happen after the write may have landed.
        msg = str(exc)
        unknown = any(
            k in msg for k in ("SetValue failed", "read-back mismatch", "value unreadable")
        )
        return _reply(
            {
                "decision": "outcome_unknown" if unknown else "refused",
                "reason_code": "webview_uia_unverified" if unknown else "webview_uia_refused",
                "detail": msg,
            },
            EXIT_FAILED,
        )
