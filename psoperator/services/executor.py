"""Authenticated executor service; the only process that injects input."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterable

from psoperator.common.auth import signature_is_valid
from psoperator.common.ipc import IPCServer
from psoperator.gatekeeper.browser_executor import BrowserCdpExecutor
from psoperator.gatekeeper.executor import DryRunExecutor, Executor, PynputExecutor
from psoperator.gatekeeper.executor_ch9329 import CH9329Executor
from psoperator.gatekeeper.webview_executor import WebView2UiaExecutor
from psoperator.runtime.actions import Action, parse_action


def build_executor(
    backend: str,
    *,
    port: str,
    baudrate: int | None,
    browser_cdp_port: int | None = None,
    browser_allowed_origins: Iterable[str] = (),
) -> Executor:
    if backend == "dryrun":
        return DryRunExecutor()
    if backend == "pynput":
        return PynputExecutor()
    if backend == "ch9329":
        return CH9329Executor(port=port, baudrate=baudrate)
    if backend == "webview-uia":
        return WebView2UiaExecutor()
    if backend == "browser-cdp":
        if browser_cdp_port is None:
            raise ValueError("browser-cdp backend requires --browser-cdp-port")
        return BrowserCdpExecutor(
            cdp_port=browser_cdp_port, allowed_origins=browser_allowed_origins
        )
    raise ValueError(f"unknown executor backend {backend!r}")


class ExecutorService:
    def __init__(
        self,
        executor: Executor,
        secret: bytes,
        max_age_s: float = 15.0,
        focus_guard: Callable[[Action], None] | None = None,
        allow_unverified_focus: bool = False,
    ) -> None:
        self._executor = executor
        self._secret = secret
        self._max_age = max_age_s
        self._focus_guard = focus_guard
        self._allow_unverified_focus = allow_unverified_focus
        self._seen_nonces: set[str] = set()

    def handle(self, request: dict) -> dict:
        body = request.get("body")
        signature = request.get("signature")
        if not isinstance(body, dict) or not isinstance(signature, str):
            return {"ok": False, "error": "missing authenticated request envelope"}
        if not signature_is_valid(self._secret, body, signature):
            return {"ok": False, "error": "invalid executor request signature"}
        nonce = body.get("nonce")
        issued_at = body.get("issued_at")
        if not isinstance(nonce, str) or nonce in self._seen_nonces:
            return {"ok": False, "error": "missing or replayed nonce"}
        if not isinstance(issued_at, (int, float)) or abs(time.time() - issued_at) > self._max_age:
            return {"ok": False, "error": "stale executor request"}
        self._seen_nonces.add(nonce)
        if len(self._seen_nonces) > 10_000:
            self._seen_nonces.clear()
            self._seen_nonces.add(nonce)
        try:
            action = parse_action(json.dumps(body["action"]), trusted_executor=True)
            # R-301: re-check window identity and focus immediately before real
            # OS input; browser-cdp enforces origin + attested-label binding in-protocol.
            if self._executor.name not in ("dry-run", "browser-cdp"):
                if self._focus_guard is None:
                    if not self._allow_unverified_focus:
                        raise RuntimeError("real executor requires a focus guard")
                else:
                    self._focus_guard(action)
            return {
                "ok": True,
                "executor": self._executor.name,
                "outcome": self._executor.execute(action),
            }
        except Exception as exc:
            return {
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
                "unverified": bool(getattr(exc, "unverified", False)),
            }


def serve(
    host: str,
    port: int,
    executor: Executor,
    secret: bytes,
    focus_guard: Callable[[Action], None] | None = None,
    allow_unverified_focus: bool = False,
) -> None:
    service = ExecutorService(
        executor, secret, focus_guard=focus_guard, allow_unverified_focus=allow_unverified_focus
    )
    IPCServer(host, port).serve_forever(service.handle)
