"""Single-step ``dx verify-gui --journey`` bridge for WebView2 windows (R-303):
frame hash + UIA controls via :class:`WebView2Uia` (``fill_uia``/``click_uia``/``assert_env``).
"""

from __future__ import annotations

import base64
import ctypes
import io
import json
import os
import time
from collections.abc import Callable, Mapping
from ctypes import wintypes
from typing import Any

from psoperator.perception.capture import MSSCapture
from psoperator.perception.webview_uia import WebView2Uia, WebView2UiaError

EXIT_FAILED = 1
EXIT_OUTCOME_UNKNOWN = 3
MAX_POSTCONDITIONS = 16


def _class_of(hwnd: int, user32: Any = None) -> str:
    user32 = user32 if user32 is not None else ctypes.WinDLL("user32", use_last_error=True)
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    buf = ctypes.create_unicode_buffer(256)
    if not user32.GetClassNameW(hwnd, buf, 256):
        raise WebView2UiaError("window class could not be read")
    return buf.value


def find_visible_window_by_class(class_name: str) -> int:
    if not class_name:
        raise WebView2UiaError("window class must be non-empty")
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
    user32.GetWindow.restype = wintypes.HWND
    found: list[int] = []
    cb_type = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
        wintypes.BOOL, wintypes.HWND, wintypes.LPARAM
    )

    def _cb(hwnd, _lparam):
        if not user32.IsWindowVisible(hwnd) or user32.GetWindow(hwnd, 4):
            return True
        try:
            cls = _class_of(hwnd, user32)
        except WebView2UiaError:
            return True  # transient/closing window: skip, never abort EnumWindows
        if cls == class_name:
            found.append(int(hwnd or 0))
        return True

    if not user32.EnumWindows(cb_type(_cb), 0):
        raise WebView2UiaError("EnumWindows failed")
    if len(found) != 1:
        raise WebView2UiaError(
            f"expected 1 visible unowned {class_name!r} window, found {len(found)}"
        )
    return found[0]


def _reply(payload: dict[str, Any], code: int = 0) -> int:
    print(json.dumps(payload))
    return code


def _validate_postconditions(raw: Any, kind: str) -> list[dict[str, Any]] | None:
    """Return validated postconditions, or None if malformed/unsupported."""
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_POSTCONDITIONS:
        return None
    if kind not in ("fill_uia", "click_uia", "assert_env"):
        return None
    for cond in raw:
        if not isinstance(cond, dict) or len(cond) != 1:
            return None
        if set(cond) == {"env_equals"}:
            mapping = cond["env_equals"]
            if not (
                kind == "assert_env"
                and isinstance(mapping, dict)
                and mapping
                and all(isinstance(k, str) and k and isinstance(v, str) for k, v in mapping.items())
            ):
                return None
            continue
        if kind == "assert_env":
            return None
        if set(cond) == {"control_value_equals"} and kind == "fill_uia":
            c = cond["control_value_equals"]
            if not isinstance(c, dict) or set(c) != {"automation_id", "text"}:
                return None
            if not (
                isinstance(c["automation_id"], str)
                and c["automation_id"]
                and isinstance(c["text"], str)
            ):
                return None
            continue
        if set(cond) == {"control_present"}:
            c = cond["control_present"]
            if not isinstance(c, dict) or not set(c) <= {"automation_id", "enabled"}:
                return None
            if not (
                isinstance(c.get("automation_id"), str)
                and c["automation_id"]
                and ("enabled" not in c or type(c["enabled"]) is bool)
            ):
                return None
            continue
        return None
    return raw


def _check_postconditions(
    adapter: WebView2Uia, conds: list[dict[str, Any]], *, settle_timeout_s: float = 2.0
) -> tuple[dict[str, Any], int] | None:
    """Re-read state after a fill/click; None means verified, else exit 3."""
    deadline = time.monotonic() + settle_timeout_s
    for cond in conds:
        if "control_value_equals" in cond:
            check = cond["control_value_equals"]
            try:
                actual = adapter.read_value(check["automation_id"])
            except Exception as exc:
                return _unknown_reply("postcondition-unverified", str(exc))
            if actual != check["text"]:
                return _unknown_reply("postcondition-unverified")
        elif "control_present" in cond:
            check = cond["control_present"]
            while True:
                try:
                    matches = adapter.controls(automation_id=check["automation_id"])
                    matched = (
                        len(matches) == 1
                        and matches[0].automation_id == check["automation_id"]
                        and ("enabled" not in check or matches[0].enabled == check["enabled"])
                    )
                except Exception as exc:
                    return _unknown_reply("postcondition-unverified", str(exc))
                if matched:
                    break
                if time.monotonic() >= deadline:
                    return _unknown_reply("postcondition-unverified")
                time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
        else:
            return _unknown_reply("postcondition-unverified", "unsupported postcondition")
    return None


def _failed_decision(reason_code: str, detail: str = "") -> tuple[dict[str, Any], int]:
    return {
        "decision": "refused",
        "reason_code": reason_code,
        **({"detail": detail} if detail else {}),
    }, EXIT_FAILED


def _unknown_reply(reason_code: str, detail: str = "") -> tuple[dict[str, Any], int]:
    return {
        "decision": "outcome_unknown",
        "reason_code": reason_code,
        **({"detail": detail} if detail else {}),
    }, EXIT_OUTCOME_UNKNOWN


def run_webview_journey_step(
    raw_request: str,
    *,
    window_class: str = "Tauri Window",
    hwnd: int | None = None,
    adapter_factory: Callable[[int], WebView2Uia] = WebView2Uia,
    capture_factory: Callable[[], Any] = lambda: MSSCapture(monitor=1),
    class_reader: Callable[[int], str] = _class_of,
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
        if not window_class:
            raise WebView2UiaError("window class must be non-empty")
        if hwnd is not None and class_reader(hwnd) != window_class:
            raise WebView2UiaError(f"hwnd class does not match {window_class!r}")
        target_hwnd = hwnd if hwnd is not None else find_visible_window_by_class(window_class)
        adapter = adapter_factory(target_hwnd)
    except Exception as exc:
        return _reply({"error": f"webview_bind_failed: {exc}"}, EXIT_FAILED)

    op = payload.get("op")
    if op == "observe":
        try:
            controls = [vars(c) for c in adapter.controls()]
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
        return _reply(*_failed_decision("unsupported_op"))

    action = payload.get("action")
    if not isinstance(action, dict) or not isinstance(action.get("kind"), str):
        return _reply(*_failed_decision("invalid_action"))
    kind = action["kind"]
    conds = _validate_postconditions(payload.get("postconditions"), kind)
    if conds is None:
        return _reply(*_failed_decision("invalid_postconditions"))

    if kind == "assert_env":
        name, expected = action.get("name"), action.get("equals")
        if not isinstance(name, str) or not isinstance(expected, str) or not name:
            return _reply(*_failed_decision("invalid_assert_env"))
        if env.get(name) != expected:
            return _reply(*_failed_decision("sandbox_env_mismatch"))
        for cond in conds:
            if any(env.get(k) != v for k, v in cond["env_equals"].items()):
                return _reply(*_unknown_reply("postcondition-unverified"))
        return _reply({"decision": "approved", "reason_code": "env_verified"})

    control = action.get("control")
    aid = control.get("automation_id") if isinstance(control, dict) else None
    if not isinstance(aid, str) or not aid:
        return _reply(*_failed_decision("missing_automation_id"))
    expected_hwnd = payload.get("expected_window_handle")
    if expected_hwnd is not None and (
        type(expected_hwnd) is not int or expected_hwnd != target_hwnd
    ):
        return _reply(*_failed_decision("window_changed"))
    if hwnd is None and expected_hwnd is None:
        return _reply(*_failed_decision("missing_window_handle"))

    try:
        if kind == "fill_uia":
            text = action.get("text")
            if not isinstance(text, str):
                return _reply(*_failed_decision("invalid_fill_text"))
            adapter.fill(aid, text)
            unverified = _check_postconditions(adapter, conds)
            if unverified is not None:
                return _reply(*unverified)
            return _reply({"decision": "approved", "reason_code": "webview_uia_fill"})
        if kind == "click_uia":
            adapter.click(aid)
            unverified = _check_postconditions(adapter, conds)
            if unverified is not None:
                return _reply(*unverified)
            return _reply({"decision": "approved", "reason_code": "webview_uia_invoke"})
        return _reply(*_failed_decision(f"unsupported_webview_action:{kind}"))
    except Exception as exc:
        if bool(getattr(exc, "unverified", False)):
            return _reply(*_unknown_reply("webview_uia_unverified", str(exc)))
        return _reply(*_failed_decision("webview_uia_refused", str(exc)))
