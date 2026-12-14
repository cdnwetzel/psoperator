"""Authenticated executor proxy used by the process-separated gatekeeper."""

from __future__ import annotations

import socket
import time
import uuid

from psoperator.common.auth import sign_payload
from psoperator.common.ipc import IPCError, recv_json, send_json
from psoperator.runtime.actions import Action


class ExecutionUnverifiedError(RuntimeError):
    """The executor may already have mutated the target before failing."""

    unverified = True


class RemoteExecutor:
    name = "remote"

    def __init__(self, host: str, port: int, secret: bytes, timeout_s: float = 10.0) -> None:
        self._host = host
        self._port = port
        self._secret = secret
        self._timeout = timeout_s

    def execute(self, action: Action) -> str:
        body = {
            "action": action.to_dict(),
            "issued_at": time.time(),
            "nonce": uuid.uuid4().hex,
        }
        envelope = {"body": body, "signature": sign_payload(self._secret, body)}
        try:
            sock = socket.create_connection((self._host, self._port), timeout=self._timeout)
        except OSError as exc:
            raise RuntimeError(f"executor unreachable before send: {exc}") from exc
        with sock:
            sock.settimeout(self._timeout)
            try:
                send_json(sock, envelope)
                response = recv_json(sock)
            except (IPCError, OSError) as exc:
                raise ExecutionUnverifiedError(f"executor reply lost after send: {exc}") from exc
        if not response.get("ok"):
            message = str(response.get("error", "remote executor rejected request"))
            if response.get("unverified") is True:
                raise ExecutionUnverifiedError(message)
            raise RuntimeError(message)
        backend = str(response.get("executor", "remote"))
        self.name = "dry-run" if backend == "dry-run" else f"remote:{backend}"
        return str(response.get("outcome", "remote executor completed"))
