"""LoopbackCdp transport: strict handshake, framing, and /json/list guards."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import socket
import threading

import pytest

from psoperator.perception.browser_cdp import CdpError, LoopbackCdp


def _accept_for(key: str) -> str:
    return base64.b64encode(
        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    ).decode()


def _serve_once(handler):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    t = threading.Thread(target=handler, args=(srv,), daemon=True)
    t.start()
    return port, srv, t


def _key_of(req: str) -> str:
    return next(
        line.split(":", 1)[1].strip()
        for line in req.splitlines()
        if line.lower().startswith("sec-websocket-key:")
    )


def _handshake(accept: str) -> bytes:
    return (
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    ).encode()


def test_call_roundtrip_with_trailing_frame_in_handshake_packet():
    def _server(srv):
        conn, _ = srv.accept()
        key = _key_of(conn.recv(4096).decode())
        reply = json.dumps({"id": 1, "result": {"result": {"value": 42}}}).encode()
        conn.sendall(_handshake(_accept_for(key)) + bytes([0x81, len(reply)]) + reply)
        client_frame = conn.recv(4096)
        assert client_frame[1] & 0x80  # client frames must be masked
        conn.close()
        srv.close()

    port, _, t = _serve_once(_server)
    cdp = LoopbackCdp(f"ws://127.0.0.1:{port}/devtools/page/1", timeout_s=3.0)
    assert cdp.evaluate("1+1") == 42
    cdp.close()
    t.join(timeout=1.0)


@pytest.mark.parametrize(
    "tail",
    [
        b"\x81\xfe\x00\x02{}",  # masked server frame refused
        b"\x01\x02{}",  # fragmented (FIN=0) data frame refused
        b"\x80\x02{}",  # continuation frame refused
    ],
)
def test_strict_frame_validation_rejects_masked_fragmented_continuation(tail):
    def _server(srv):
        conn, _ = srv.accept()
        key = _key_of(conn.recv(4096).decode())
        conn.sendall(_handshake(_accept_for(key)) + tail)
        conn.close()
        srv.close()

    port, _, _ = _serve_once(_server)
    cdp = LoopbackCdp(f"ws://127.0.0.1:{port}/devtools/page/1", timeout_s=3.0)
    with pytest.raises(CdpError, match="refused"):
        cdp.call("Runtime.enable")
    cdp.close()


def test_wrong_accept_header_and_crlf_path_refused():
    def _server(srv):
        conn, _ = srv.accept()
        conn.recv(4096)
        conn.sendall(_handshake("bogus"))
        conn.close()
        srv.close()

    port, _, _ = _serve_once(_server)
    with pytest.raises(CdpError):
        LoopbackCdp(f"ws://127.0.0.1:{port}/devtools/page/1", timeout_s=3.0)
    for bad in (
        "ws://127.0.0.1:9222/a\r\nX-Injected: 1",
        "ws://127.0.0.1:9222",
        "ws://192.0.2.5:9222/devtools/page/1",
    ):
        with pytest.raises(CdpError):
            LoopbackCdp(bad)


def test_attach_refuses_redirect_status_and_non_loopback_cdp_port():
    class _Redirect(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), _Redirect)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with pytest.raises(CdpError):
            LoopbackCdp.attach(srv.server_address[1], timeout_s=2.0)
    finally:
        srv.shutdown()


@pytest.mark.skipif(not socket.has_ipv6, reason="IPv6 loopback unavailable")
def test_attach_200_ok_and_ipv6_host_header():
    def _ws_server(srv):
        conn, _ = srv.accept()
        req = conn.recv(4096).decode()
        assert "Host: [::1]:" in req.splitlines()[1]
        key = _key_of(req)
        conn.sendall(_handshake(_accept_for(key)))
        conn.close()
        srv.close()

    srv6 = socket.socket(socket.AF_INET6)
    srv6.bind(("::1", 0))
    srv6.listen(1)
    ws_port = srv6.getsockname()[1]
    threading.Thread(target=_ws_server, args=(srv6,), daemon=True).start()

    class _Targets(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps(
                [
                    {
                        "type": "page",
                        "url": "https://portal.example/",
                        "webSocketDebuggerUrl": f"ws://[::1]:{ws_port}/devtools/page/1",
                    }
                ]
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    http_srv = http.server.HTTPServer(("127.0.0.1", 0), _Targets)
    t = threading.Thread(target=http_srv.serve_forever, daemon=True)
    t.start()
    try:
        cdp = LoopbackCdp.attach(http_srv.server_address[1], timeout_s=3.0)
        assert cdp.target_url == "https://portal.example/"
        cdp.close()
    finally:
        http_srv.shutdown()
    for bad_timeout in (0, -1, float("nan"), True):
        with pytest.raises(CdpError):
            LoopbackCdp(f"ws://127.0.0.1:{ws_port}/devtools/page/1", timeout_s=bad_timeout)
    with pytest.raises(CdpError):
        LoopbackCdp("ws://127.0.0.1:99999/devtools/page/1")
