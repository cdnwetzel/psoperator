"""Signed WebView2 observation: mapping, allowlist/foreground guards, R-203, fail-closed."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from PIL import Image
from pydantic import ValidationError

from psoperator.common.attestation import AttestationKey, AttestationKeyring, SnapshotSigner
from psoperator.common.schema import OBSERVER_PROTOCOL_VERSION, AttestedSnapshot, ObserverRequest
from psoperator.gatekeeper.attestation_gate import AttestationGate
from psoperator.perception.capture import Frame
from psoperator.perception.webview_snapshot import WebView2SnapshotBuilder, resolve_webview_hwnd
from psoperator.perception.webview_uia import UiaControl, WebView2UiaError
from psoperator.services.observer import ObserverService
from psoperator.services.observer_client import ObserverClient

KEY = AttestationKey("observer-webview", b"w" * 32, created_at=90.0)
EPOCH = "e" * 64


class _FakeAdapter:
    def __init__(self, controls):
        self._controls = controls
        self.include_values = None

    def controls(self, *, include_values=True):
        self.include_values = include_values
        return list(self._controls)


def _frame() -> Frame:
    return Frame.from_image(1, Image.new("RGB", (100, 80), "white"), captured_at=100.0)


def _builder(controls, max_elements=512, allowed=frozenset({"Tauri Window"})):
    adapter = _FakeAdapter(controls)
    builder = WebView2SnapshotBuilder(
        adapter_factory=lambda hwnd: adapter,
        hwnd_resolver=lambda window_class, hwnd: hwnd or 0x100,
        max_elements=max_elements,
        allowed_window_classes=allowed,
    )
    return builder, adapter


def _service(capture, webview_builder=None):
    nonces = iter(range(1, 100))
    signer = SnapshotSigner(
        KEY, ttl_s=10.0, observer_epoch=EPOCH, nonce_factory=lambda: f"{next(nonces):064x}"
    )
    return ObserverService(capture, signer, webview_builder=webview_builder, clock=lambda: 100.5)


def test_webview_snapshot_maps_interactive_controls_without_values_or_static_text():
    controls = [
        UiaControl("Edit", "Folder", "root", (10, 20, 110, 45), True, "secret"),
        UiaControl("Button", "Go", "go", (10, 50, 60, 75), True, None),
        UiaControl("Text", "Debtor SSN 123-45-6789", "ssn-text", (0, 0, 50, 10), True),
        UiaControl("Button", "NoId", "", (0, 0, 10, 10), True),
        UiaControl("Button", "Collapsed", "hidden", (0, 0, 0, 0), True),
    ]
    builder, adapter = _builder(controls)
    snap = builder.build(_frame(), window_class="Tauri Window")
    assert adapter.include_values is False
    assert [(e.element_id, e.bbox) for e in snap.elements] == [
        ("webview-root", (10, 20, 100, 25)),
        ("webview-go", (10, 50, 50, 25)),
    ]
    dumped = snap.model_dump_json()
    assert "123-45-6789" not in dumped and "secret" not in dumped


def test_webview_snapshot_rejects_bad_ids_cap_overflow_and_late_duplicate():
    for bad_aid in (" dup", "dup ", "x" * 121):
        builder, _ = _builder([UiaControl("Edit", "One", bad_aid, (0, 0, 10, 10), True)])
        with pytest.raises(WebView2UiaError, match="invalid WebView2 automation_id"):
            builder.build(_frame(), window_class="Tauri Window")
    controls = [
        UiaControl("Button", f"B{i}", f"b{i}", (0, i * 12, 10, i * 12 + 10), True) for i in range(3)
    ]
    with pytest.raises(WebView2UiaError, match="exceeds max_elements"):
        _builder(controls, max_elements=2)[0].build(_frame(), window_class="Tauri Window")
    controls = [
        UiaControl("Button", "B0", "b0", (0, 0, 10, 10), True),
        UiaControl("Button", "B1", "b1", (0, 12, 10, 22), True),
        UiaControl("Button", "Late dup", "b0", (0, 24, 10, 34), True),
    ]
    with pytest.raises(WebView2UiaError, match="duplicate WebView2 automation_id"):
        _builder(controls, max_elements=3)[0].build(_frame(), window_class="Tauri Window")
    with pytest.raises(WebView2UiaError, match="not allow-listed"):
        _builder([], allowed=frozenset({"Allowed Window"}))[0].build(
            _frame(), window_class="Tauri Window"
        )


class _FakeU32:
    def __init__(self, cls="Tauri Window", visible=1, owner=0, root=0x100, fg=0x100):
        self.cls, self.visible, self.owner, self.root, self.fg = cls, visible, owner, root, fg

    def GetClassNameW(self, hwnd, buf, n):
        buf.value = self.cls
        return len(self.cls)

    def IsWindowVisible(self, hwnd):
        return self.visible

    def GetWindow(self, hwnd, cmd):
        return self.owner

    def GetAncestor(self, hwnd, cmd):
        return self.root

    def GetForegroundWindow(self):
        return self.fg

    def EnumWindows(self, cb, lparam):
        cb(0x100, 0)
        return 1


def test_resolve_webview_hwnd_enforces_foreground_visible_unowned_class():
    for bad in (
        _FakeU32(cls="Other Window"),
        _FakeU32(visible=0),
        _FakeU32(owner=0x200),
        _FakeU32(root=0x200),
        _FakeU32(fg=0x200),
    ):
        for explicit in (True, False):
            with pytest.raises(WebView2UiaError):
                resolve_webview_hwnd("Tauri Window", hwnd=0x100 if explicit else None, u32=bad)
    assert resolve_webview_hwnd("Tauri Window", u32=_FakeU32()) == 0x100


def test_observer_request_strict_types_and_health_rejection():
    for bad in (
        {"webview_hwnd": True},
        {"webview_hwnd": "256"},
        {"webview_hwnd": 2**63},
        {"webview_hwnd": 256},
        {"webview_window_class": "Tauri Window", "extra": 1},
    ):
        with pytest.raises(ValidationError):
            ObserverRequest(version=2, op="observe", **bad)
    with pytest.raises(ValidationError):
        ObserverRequest(version=2, op="health", webview_window_class="Tauri Window")


def test_observer_service_signs_webview_snapshot_admitted_by_r203_gate():
    capture = SimpleNamespace(grab=_frame)
    builder, _ = _builder([UiaControl("Button", "Go", "go", (1, 2, 11, 12), True)])
    reply = _service(capture, webview_builder=builder).handle(
        {"version": 2, "op": "observe", "webview_window_class": "Tauri Window"}
    )
    assert reply["ok"] is True
    envelope = AttestedSnapshot.model_validate(reply["attestation"])
    assert [e.element_id for e in envelope.snapshot.elements] == ["webview-go"]
    gate = AttestationGate(AttestationKeyring([KEY]), expected_epoch=EPOCH, clock=lambda: 101.5)
    assert gate.admit(envelope).frame_hash == envelope.snapshot.frame_hash


def test_observer_service_fails_closed_without_builder_or_on_duplicate():
    capture = SimpleNamespace(grab=_frame)
    reply = _service(capture).handle(
        {"version": 2, "op": "observe", "webview_window_class": "Tauri Window"}
    )
    assert reply["ok"] is False and "no WebView2 snapshot builder" in reply["error"]
    dups = [
        UiaControl("Edit", "One", "dup", (0, 0, 10, 10), True),
        UiaControl("Edit", "Two", "dup", (0, 20, 10, 30), True),
    ]
    reply = _service(capture, webview_builder=_builder(dups)[0]).handle(
        {"version": 2, "op": "observe", "webview_window_class": "Tauri Window"}
    )
    assert reply["ok"] is False and "duplicate WebView2 automation_id" in reply["error"]


def test_observer_client_sends_webview_params(monkeypatch):
    sent = []
    builder, _ = _builder([UiaControl("Button", "Go", "go", (1, 2, 11, 12), True)])
    envelope = SnapshotSigner(KEY, ttl_s=10.0, observer_epoch=EPOCH).sign(
        builder.build(_frame(), window_class="Tauri Window"), issued_at=100.5
    )
    health = {
        "status": "ready",
        "backend": "test",
        "started_at": 99.0,
        "attestation_key_id": KEY.key_id,
        "observer_epoch": EPOCH,
    }

    def fake_request(host, port, payload, timeout):
        sent.append(payload)
        return {
            "protocol_version": OBSERVER_PROTOCOL_VERSION,
            "ok": True,
            "attestation": envelope.model_dump(mode="json"),
            "health": health,
        }

    monkeypatch.setattr("psoperator.services.observer_client.ipc_request", fake_request)
    result = ObserverClient("127.0.0.1", 8767).observe(
        webview_window_class="Tauri Window", webview_hwnd=0x100
    )
    assert result.snapshot.elements[0].element_id == "webview-go"
    assert (sent[0]["webview_window_class"], sent[0]["webview_hwnd"]) == ("Tauri Window", 0x100)
