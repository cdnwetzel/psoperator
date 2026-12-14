"""Single-step ``dx verify-gui --journey`` bridge for WebView2 windows (R-303).

Observation goes through ``ObserverService`` (signed R-203 WebView2 snapshot)
and every mutating ``fill_uia`` / ``click_uia`` goes through
``GatekeeperService`` -> ``ExecutorService`` (``WebView2UiaExecutor``). This
module never calls ``WebView2Uia.fill`` or ``WebView2Uia.click``; UIA is used
here only for read-only control/postcondition readback and ``assert_env``
preflight. A lost reply or unverified post-write state exits 3
(``outcome_unknown``), never a clean refusal.
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
from collections.abc import Callable, Mapping
from typing import Any

from psoperator.common.ipc import IPCError
from psoperator.common.schema import LOWER_SHA256_PATTERN
from psoperator.config import PSOperatorConfig, load_config
from psoperator.gatekeeper.webview_executor import automation_id_of
from psoperator.perception.webview_snapshot import resolve_webview_hwnd
from psoperator.perception.webview_uia import WebView2Uia
from psoperator.runtime.service_loop import _send_and_recv
from psoperator.services.observer_client import ObserverClient, ObserverUnavailable

EXIT_FAILED = 1
EXIT_OUTCOME_UNKNOWN = 3
MAX_POSTCONDITIONS = 16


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
    config: PSOperatorConfig | None = None,
    observer_client: Any | None = None,
    uia_factory: Callable[[int], WebView2Uia] = WebView2Uia,
    hwnd_resolver: Callable[[str, int | None], int] = resolve_webview_hwnd,
    transport: Callable[[str, int, dict[str, Any], float], dict[str, Any]] = _send_and_recv,
    env: Mapping[str, str] | None = None,
) -> int:
    env = os.environ if env is None else env
    cfg = config or load_config()
    observer = observer_client or ObserverClient(
        cfg.observer_host, cfg.observer_port, timeout=cfg.observer_timeout_s
    )
    try:
        payload = json.loads(raw_request)
    except ValueError as exc:
        return _reply({"error": f"invalid JSON: {exc}"}, EXIT_FAILED)
    if not isinstance(payload, dict):
        return _reply({"error": "request must be a JSON object"}, EXIT_FAILED)

    op = payload.get("op")
    if op == "observe":
        try:
            target_hwnd = hwnd_resolver(window_class, hwnd)
            att = observer.observe(webview_window_class=window_class, webview_hwnd=target_hwnd)
            snap = att.snapshot
            controls = [vars(c) for c in uia_factory(target_hwnd).controls(include_values=True)]
            png = getattr(snap, "png_bytes", None)
            state = {"frame_id": snap.frame_id, "window_handle": target_hwnd, "controls": controls}
            obs_info = {"key_id": att.body.key_id, "frame_hash": snap.frame_hash}
            b64 = base64.b64encode(png).decode("ascii") if png else None
            return _reply({"state": state, "frame_png_b64": b64, "observer": obs_info})
        except Exception as exc:
            msg = (
                str(exc)
                if isinstance(exc, ObserverUnavailable)
                else f"webview_observe_failed: {exc}"
            )
            return _reply({"error": msg}, EXIT_FAILED)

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

    if kind not in ("fill_uia", "click_uia"):
        return _reply(*_failed_decision(f"unsupported_webview_action:{kind}"))
    control = action.get("control")
    aid = control.get("automation_id") if isinstance(control, dict) else None
    if not isinstance(aid, str) or automation_id_of(f"webview-{aid}") != aid:
        return _reply(*_failed_decision("missing_automation_id"))
    expected_hwnd = payload.get("expected_window_handle")
    if type(expected_hwnd) is not int or expected_hwnd <= 0:
        return _reply(*_failed_decision("missing_window_handle"))
    if hwnd is not None and hwnd != expected_hwnd:
        return _reply(*_failed_decision("window_changed"))
    expected_frame = payload.get("expected_frame_id")
    expected_hash = payload.get("expected_frame_hash")
    if (
        type(expected_frame) is not int
        or expected_frame < 1
        or not isinstance(expected_hash, str)
        or not re.fullmatch(LOWER_SHA256_PATTERN, expected_hash)
    ):
        return _reply(*_failed_decision("missing_frame_evidence"))
    text = action.get("text")
    if kind == "fill_uia" and not isinstance(text, str):
        return _reply(*_failed_decision("invalid_fill_text"))

    try:
        target_hwnd = hwnd_resolver(window_class, expected_hwnd)
        attestation = observer.observe(webview_window_class=window_class, webview_hwnd=target_hwnd)
    except ObserverUnavailable as exc:
        return _reply(*_failed_decision("observer_unavailable", str(exc)))
    except Exception as exc:
        return _reply(*_failed_decision("webview_bind_failed", str(exc)))
    snap = attestation.snapshot
    # ObserverService increments frame_id on every capture: require a strictly
    # newer signed frame and confirm the target element still exists in it.
    if snap.frame_id <= expected_frame:
        return _reply(*_failed_decision("frame_changed"))
    if snap.find(f"webview-{aid}") is None:
        return _reply(*_failed_decision("target_changed"))

    os_action: dict[str, Any] = {
        "action": "type" if kind == "fill_uia" else "click",
        "frame_id": snap.frame_id,
        "target_element_id": f"webview-{aid}",
        "window_handle": target_hwnd,
    }
    if kind == "fill_uia":
        os_action["text"] = text
    wire = {
        "action": os_action,
        "attestation": attestation.model_dump(mode="json"),
        "context": payload.get("context") or {},
        "webview_window_class": window_class,
        "webview_hwnd": target_hwnd,
    }
    try:
        reply = transport(cfg.gatekeeper_host, cfg.gatekeeper_port, wire, cfg.observer_timeout_s)
    except (OSError, IPCError) as exc:
        return _reply(*_unknown_reply(f"reply_lost:{exc}"))
    if reply.get("ok") is not True or not isinstance(reply.get("decision"), dict):
        err = str(reply.get("error") or reply.get("reason") or "envelope_rejected")
        pre_exec = (
            "invalid request:",
            "unauthenticated observer envelope:",
            "WebView2 ",
            "before_frame_hash ",
        )
        if err.startswith(pre_exec):
            return _reply(*_failed_decision(err))
        return _reply(*_unknown_reply(f"gatekeeper_error:{err}"))
    decision = reply["decision"]
    out_kind = str(decision.get("kind") or "unknown")
    fields = {
        "audit_seq": decision.get("audit_seq"),
        "audit_hash": decision.get("audit_hash"),
        "before_frame_hash": decision.get("before_frame_hash"),
        "after_frame_hash": decision.get("after_frame_hash"),
    }
    approved = out_kind in ("executed", "dry-run") and decision.get("approved") is True
    if out_kind == "postcondition-unverified" or (
        out_kind == "dry-run" and conds and decision.get("postcondition_result") != "passed"
    ):
        out = {
            "decision": "outcome_unknown",
            "reason_code": "postcondition-unverified",
            "detail": decision.get("reason") or "dry-run cannot verify postconditions",
            **fields,
        }
        return _reply(out, EXIT_OUTCOME_UNKNOWN)
    if not approved:
        return _reply({"decision": "refused", "reason_code": out_kind, **fields}, EXIT_FAILED)
    if out_kind == "executed":
        try:
            unverified = _check_postconditions(uia_factory(target_hwnd), conds)
        except Exception as exc:
            unverified = _unknown_reply("postcondition-unverified", str(exc))
        if unverified is not None:
            return _reply({**unverified[0], **fields}, EXIT_OUTCOME_UNKNOWN)
    return _reply({"decision": "approved", "reason_code": out_kind, **fields}, 0)
