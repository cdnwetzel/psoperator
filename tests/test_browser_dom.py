"""BrowserDomSnapshotBuilder + ObserverService signed browser-DOM snapshots."""

from __future__ import annotations

import pytest
from PIL import Image

from psoperator.common.attestation import AttestationKey, SnapshotSigner
from psoperator.common.schema import ObserverRequest
from psoperator.perception.browser_cdp import CdpError, LoopbackCdp
from psoperator.perception.browser_dom import BrowserDomError, BrowserDomSnapshotBuilder
from psoperator.perception.capture import Frame
from psoperator.runtime.transport_probe import OriginGuard, ProbeInvalidated, TransportProbe
from psoperator.services.observer import ObserverService

NOW = 1_800_000_000.0


class _FakeCdp:
    def __init__(self, payload, target_url="https://portal.example/case"):
        self.payload = payload
        self.target_url = target_url
        self.closed = False
        self.scripts = []

    def evaluate(self, expression):
        self.scripts.append(expression)
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload

    def close(self):
        self.closed = True


def _frame():
    return Frame.from_image(1, Image.new("RGB", (200, 100), "white"), captured_at=NOW)


def _payload(elements=None, url="https://portal.example/case"):
    default = [
        {"role": "textbox", "name": "Case number", "x": 10, "y": 10, "w": 120, "h": 24},
        {"role": "button", "name": "Search", "x": 140, "y": 10, "w": 60, "h": 24},
    ]
    return {"url": url, "elements": default if elements is None else elements}


def test_build_maps_semantic_locators_and_never_reads_text_values():
    fake = _FakeCdp(_payload())
    snap = BrowserDomSnapshotBuilder(cdp_factory=lambda port: fake).build(_frame(), cdp_port=9222)
    assert fake.closed is True
    assert [e.element_id for e in snap.elements] == ["browser-0", "browser-1"]
    assert snap.elements[0].label == "textbox: Case number"
    assert snap.elements[1].label == "button: Search"
    # The extraction script only reads .value for submit/button inputs, never text inputs.
    assert "isButtonInput ? el.value : ''" in fake.scripts[0]


@pytest.mark.parametrize(
    "elements",
    [
        [{"role": "button", "name": "Go", "x": 1, "y": 1, "w": 10, "h": 10}] * 2,
        [{"role": "button", "name": "", "x": 1, "y": 1, "w": 10, "h": 10}],
        [{"role": "button", "name": "Go", "x": 1, "y": 1, "w": 0, "h": 10}],
        [{"role": "button", "name": "Go", "x": True, "y": 1, "w": 10, "h": 10}],
    ],
)
def test_duplicate_unnamed_or_malformed_elements_fail_closed(elements):
    builder = BrowserDomSnapshotBuilder(cdp_factory=lambda port: _FakeCdp(_payload(elements)))
    with pytest.raises(BrowserDomError):
        builder.build(_frame(), cdp_port=9222)


def test_origin_guard_rejects_off_allowlist_browser_origin():
    probe = TransportProbe(
        origin="https://portal.example",
        verdict="headed-ok",
        probed_at=NOW - 60,
        ttl_days=1.0,
        probe_evidence_sha256="c" * 64,
    )
    guard = OriginGuard(probe, clock=lambda: NOW)
    good = BrowserDomSnapshotBuilder(
        cdp_factory=lambda port: _FakeCdp(_payload()), origin_guard=guard
    )
    assert len(good.build(_frame(), cdp_port=9222).elements) == 2
    evil = BrowserDomSnapshotBuilder(
        cdp_factory=lambda port: _FakeCdp(_payload(url="https://evil.example/")),
        origin_guard=OriginGuard(probe, clock=lambda: NOW),
    )
    with pytest.raises(ProbeInvalidated):
        evil.build(_frame(), cdp_port=9222)
    # Pre-JS target check: an off-allowlist /json/list target URL never runs page JS.
    pre_fake = _FakeCdp(_payload(), target_url="https://evil.example/")
    pre_evil = BrowserDomSnapshotBuilder(
        cdp_factory=lambda port: pre_fake, origin_guard=OriginGuard(probe, clock=lambda: NOW)
    )
    with pytest.raises(ProbeInvalidated):
        pre_evil.build(_frame(), cdp_port=9222)
    assert pre_fake.scripts == []


def test_duplicate_error_omits_element_name_and_ws_path_rejects_crlf():
    secret_name = "SSN-123-45-6789"
    dup = [{"role": "button", "name": secret_name, "x": 1, "y": 1, "w": 10, "h": 10}] * 2
    builder = BrowserDomSnapshotBuilder(cdp_factory=lambda port: _FakeCdp(_payload(dup)))
    with pytest.raises(BrowserDomError) as exc:
        builder.build(_frame(), cdp_port=9222)
    assert secret_name not in str(exc.value)
    with pytest.raises(CdpError):
        LoopbackCdp("ws://127.0.0.1:9222/devtools/page/1\r\nX-Injected: 1")


def test_observer_service_signs_browser_dom_snapshot():
    key = AttestationKey("observer-v1", b"s" * 32)
    service = ObserverService(
        _StaticCapture(),
        SnapshotSigner(key, observer_epoch="e" * 64),
        browser_builder=BrowserDomSnapshotBuilder(cdp_factory=lambda port: _FakeCdp(_payload())),
        clock=lambda: NOW,
    )
    resp = service.handle({"version": 2, "op": "observe", "browser_cdp_port": 9222})
    assert resp["ok"] is True
    snap = resp["attestation"]["body"]["snapshot"]
    assert [e["element_id"] for e in snap["elements"]] == ["browser-0", "browser-1"]
    assert len(snap["frame_hash"]) == 64 and snap["screen_size"] == [200, 100]


class _StaticCapture:
    def grab(self):
        return _frame()

    def close(self):
        pass


def test_observer_request_browser_port_validation_and_cdp_loopback_guard():
    ok = ObserverRequest.model_validate({"version": 2, "op": "observe", "browser_cdp_port": 9222})
    assert ok.browser_cdp_port == 9222
    base = {"version": 2, "op": "observe", "browser_cdp_port": 9222}
    for bad in (
        {**base, "op": "health"},
        {**base, "browser_cdp_port": 0},
        {**base, "browser_cdp_port": True},
        {**base, "webview_window_class": "Tauri Window"},
    ):
        with pytest.raises(ValueError):
            ObserverRequest.model_validate(bad)
    with pytest.raises(CdpError):
        LoopbackCdp("ws://192.0.2.10:9222/devtools/page/1")
    with pytest.raises(CdpError):
        LoopbackCdp.attach(0)
