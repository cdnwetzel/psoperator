"""Minimal stdlib loopback-only CDP client: loopback peers only, absolute deadlines, 16 MiB cap."""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import math
import os
import socket
import struct
import time
from typing import Any
from urllib.parse import urlparse

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_FRAME_BYTES = 16 * 1024 * 1024
_MAX_HANDSHAKE_BYTES = 64 * 1024
_MAX_TARGET_LIST_BYTES = 1024 * 1024
_MAX_EVENT_FRAMES = 1000


class CdpError(RuntimeError):
    """The CDP endpoint was unreachable, closed, or returned an invalid response."""


def _check_time(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0 or not math.isfinite(remaining):
        raise CdpError("CDP operation exceeded its absolute deadline")
    return remaining


def _check_timeout(timeout_s: float) -> None:
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(timeout_s)
        or timeout_s <= 0
    ):
        raise CdpError("timeout_s must be a positive finite number")


def _encode_frame(payload: bytes) -> bytes:
    n = len(payload)
    if n < 126:
        header = struct.pack("!BB", 0x81, 0x80 | n)
    elif n <= 0xFFFF:
        header = struct.pack("!BBH", 0x81, 0x80 | 126, n)
    else:
        header = struct.pack("!BBQ", 0x81, 0x80 | 127, n)
    key = os.urandom(4)
    return header + key + bytes(b ^ key[i % 4] for i, b in enumerate(payload))


class LoopbackCdp:
    """One attached loopback Chrome page target with bounded JSON calls."""

    def __init__(self, ws_url: str, timeout_s: float = 10.0, *, target_url: str = "") -> None:
        _check_timeout(timeout_s)
        parsed = urlparse(ws_url)
        try:
            port = parsed.port
        except ValueError as exc:
            raise CdpError(f"invalid CDP websocket port in {ws_url!r}") from exc
        if (
            parsed.scheme != "ws"
            or parsed.hostname not in _LOOPBACK_HOSTS
            or port is None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or not parsed.path.startswith("/")
            or any(ord(c) < 0x21 or ord(c) > 0x7E for c in parsed.path)
        ):
            raise CdpError(f"refusing non-loopback or malformed CDP websocket URL: {ws_url!r}")
        try:
            infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
            if not infos or any(not ipaddress.ip_address(i[4][0]).is_loopback for i in infos):
                raise CdpError("CDP hostname did not resolve exclusively to loopback")
        except socket.gaierror as exc:
            raise CdpError(f"cannot resolve CDP host {parsed.hostname!r}") from exc
        deadline = time.monotonic() + timeout_s
        self._timeout_s, self._next_id, self._buffer = timeout_s, 1, bytearray()
        self.target_url = target_url
        sock = self._connect(infos, deadline)
        self._sock = sock
        try:
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            req = (
                f"GET {parsed.path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
            sock.settimeout(_check_time(deadline))
            sock.sendall(req)
            resp = bytearray()
            while b"\r\n\r\n" not in resp:
                sock.settimeout(_check_time(deadline))
                chunk = sock.recv(4096)
                if not chunk:
                    raise CdpError("CDP closed during websocket handshake")
                resp.extend(chunk)
                if len(resp) > _MAX_HANDSHAKE_BYTES:
                    raise CdpError("CDP handshake exceeded 64 KiB")
            head, tail = bytes(resp).split(b"\r\n\r\n", 1)
            self._buffer.extend(tail)
            lines = head.decode("ascii").split("\r\n")
            if not lines[0].startswith("HTTP/1.1 101 "):
                raise CdpError("CDP websocket upgrade refused")
            headers = {
                k.strip().lower(): v.strip()
                for line in lines[1:]
                if ":" in line
                for k, v in [line.split(":", 1)]
            }
            accept = base64.b64encode(hashlib.sha1((key + _GUID).encode()).digest()).decode()
            conn_tokens = [t.strip().lower() for t in headers.get("connection", "").split(",")]
            if (
                headers.get("sec-websocket-accept") != accept
                or headers.get("upgrade", "").lower() != "websocket"
                or "upgrade" not in conn_tokens
            ):
                raise CdpError("CDP websocket upgrade headers invalid")
        except CdpError:
            sock.close()
            raise
        except (OSError, UnicodeDecodeError) as exc:
            sock.close()
            raise CdpError(f"CDP websocket handshake failed: {exc}") from exc

    @staticmethod
    def _connect(infos: list[Any], deadline: float) -> socket.socket:
        last_error: OSError | None = None
        for family, socktype, proto, _, sockaddr in infos:
            try:
                sock = socket.socket(family, socktype, proto)
                try:
                    sock.settimeout(_check_time(deadline))
                    sock.connect(sockaddr)
                    return sock
                except Exception:
                    sock.close()
                    raise
            except OSError as exc:
                last_error = exc
        raise CdpError(f"CDP connection failed: {last_error}")

    @classmethod
    def attach(cls, port: int, timeout_s: float = 10.0) -> LoopbackCdp:
        if type(port) is not int or not 1 <= port <= 65535:
            raise CdpError("CDP port must be an integer in 1..65535")
        _check_timeout(timeout_s)
        deadline = time.monotonic() + timeout_s
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout_s)
        try:
            conn.request("GET", "/json/list")
            resp = conn.getresponse()
            if resp.status != 200:
                raise CdpError(f"CDP /json/list returned HTTP {resp.status}")
            raw = bytearray()
            while True:
                raw_sock = getattr(getattr(resp.fp, "raw", None), "_sock", None)
                if raw_sock is not None:
                    raw_sock.settimeout(_check_time(deadline))
                chunk = resp.read1(65536)
                if not chunk:
                    break
                raw.extend(chunk)
                if len(raw) > _MAX_TARGET_LIST_BYTES:
                    raise CdpError("CDP target list exceeded 1 MiB cap")
            targets = json.loads(bytes(raw).decode("utf-8"))
        except CdpError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise CdpError(f"cannot list CDP targets on port {port}: {exc}") from exc
        finally:
            conn.close()
        if not isinstance(targets, list):
            raise CdpError("CDP target list was not a JSON array")
        pages = [
            t
            for t in targets
            if isinstance(t, dict) and t.get("type") == "page" and t.get("webSocketDebuggerUrl")
        ]
        if not pages:
            raise CdpError(f"no attachable page target on port {port}")
        return cls(
            str(pages[0]["webSocketDebuggerUrl"]),
            _check_time(deadline),
            target_url=str(pages[0].get("url") or ""),
        )

    def _recv_exact(self, n: int, deadline: float) -> bytes:
        if n > _MAX_FRAME_BYTES:
            raise CdpError("CDP frame exceeds 16 MiB cap")
        while len(self._buffer) < n:
            self._sock.settimeout(_check_time(deadline))
            try:
                chunk = self._sock.recv(max(n - len(self._buffer), 4096))
            except OSError as exc:
                raise CdpError(f"CDP recv failed: {exc}") from exc
            if not chunk:
                raise CdpError("CDP websocket closed mid-frame")
            self._buffer.extend(chunk)
        out = bytes(self._buffer[:n])
        del self._buffer[:n]
        return out

    def _decode_frame(self, deadline: float) -> tuple[int, bytes]:
        b1, b2 = self._recv_exact(2, deadline)
        opcode = b1 & 0x0F
        if (
            b2 & 0x80
            or (b1 & 0x70)
            or (opcode not in (0x1, 0x8, 0x9, 0xA))
            or (opcode != 0x1 and not (b1 & 0x80))
        ):
            raise CdpError("masked, fragmented, RSV, or continuation server frame refused")
        length = b2 & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", self._recv_exact(2, deadline))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._recv_exact(8, deadline))
        if opcode != 0x1 and length > 125:
            raise CdpError("oversized control frame refused")
        return opcode, self._recv_exact(length, deadline) if length else b""

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        msg_id = self._next_id
        self._next_id += 1
        deadline = time.monotonic() + self._timeout_s
        payload = json.dumps({"id": msg_id, "method": method, "params": params or {}}).encode()
        if len(payload) > _MAX_FRAME_BYTES:
            raise CdpError("outgoing CDP message exceeds 16 MiB cap")
        self._sock.settimeout(_check_time(deadline))
        try:
            self._sock.sendall(_encode_frame(payload))
        except OSError as exc:
            raise CdpError(f"CDP send failed: {exc}") from exc
        for _ in range(_MAX_EVENT_FRAMES + 1):
            opcode, frame = self._decode_frame(deadline)
            if opcode == 0x8:
                raise CdpError("CDP websocket closed by peer")
            if opcode in (0x9, 0xA):
                continue
            try:
                reply = json.loads(frame.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise CdpError("CDP returned invalid JSON") from exc
            if not isinstance(reply, dict) or reply.get("id") != msg_id:
                continue
            if "error" in reply:
                raise CdpError(f"CDP {method} failed: {reply['error']}")
            result = reply.get("result")
            return result if isinstance(result, dict) else {}
        raise CdpError(f"CDP {method} exceeded event frame cap")

    def evaluate(self, expression: str) -> Any:
        result = self.call("Runtime.evaluate", {"expression": expression, "returnByValue": True})
        if "exceptionDetails" in result:
            raise CdpError(f"page script raised: {result['exceptionDetails']}")
        remote = result.get("result")
        if remote is not None and not isinstance(remote, dict):
            raise CdpError("CDP Runtime.evaluate returned a non-object result")
        return (remote or {}).get("value")

    def close(self) -> None:
        self._sock.close()
