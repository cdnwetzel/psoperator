"""R-303 WebView2 journey-step bridge: service-routed act, readback, fail-closed."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace

import pytest
from PIL import Image

from psoperator import cli
from psoperator.common.attestation import AttestationKey, SnapshotSigner
from psoperator.common.schema import AttestedSnapshot, PerceptionSnapshot, UIElementRef
from psoperator.config import load_config
from psoperator.perception.capture import Frame
from psoperator.perception.webview_uia import UiaControl, WebView2UiaError
from psoperator.runtime import webview_journey as wj
from psoperator.runtime.webview_journey import EXIT_OUTCOME_UNKNOWN, run_webview_journey_step
from psoperator.services.observer_client import ObserverUnavailable

SANDBOX = {"NJCOURTS_WRITS_SANDBOX_ROOT": r"C:\Temp\writs-e2e"}
FRAME_HASH = "a" * 64
KEY = AttestationKey("observer-v1", b"s" * 32)


class _FakeAdapter:
    def __init__(self, hwnd):
        self.hwnd, self.values, self.calls = hwnd, {"root": r"C:\example\old"}, []
        self.read_fail_with = self.controls_fail_with = None
        self.stop_enabled = True
        self.go_clicked = False
        self.extra_controls = []

    def controls(self, *, automation_id=None, include_values=True):
        if self.controls_fail_with:
            raise self.controls_fail_with
        controls = [
            UiaControl("Edit", "Folder", "root", (1, 2, 3, 4), True, self.values["root"]),
            *self.extra_controls,
        ]
        if self.go_clicked:
            controls.append(
                UiaControl("Button", "Stop", "stop", (5, 6, 7, 8), self.stop_enabled, None)
            )
        else:
            controls.append(UiaControl("Button", "Go", "go", (5, 6, 7, 8), True, None))
        return [c for c in controls if automation_id is None or c.automation_id == automation_id]

    def fill(self, aid, text):  # pragma: no cover - bridge must never write directly
        self.calls.append(("fill", aid, text))

    def read_value(self, aid):
        if self.read_fail_with:
            raise self.read_fail_with
        return self.values[aid]

    def click(self, aid):  # pragma: no cover - bridge must never write directly
        self.calls.append(("click", aid))


def _attestation(frame_id=8, frame_hash=FRAME_HASH):
    els = tuple(
        UIElementRef(
            element_id=f"webview-{aid}",
            frame_id=frame_id,
            label=label,
            bbox=(5, 6, 3, 2),
            control_type=ctype,
            source="a11y",
        )
        for aid, label, ctype in (("go", "Go", "Button"), ("root", "Folder", "Edit"))
    )
    snap = PerceptionSnapshot(
        frame_id=frame_id,
        captured_at=1000.0 + frame_id,
        frame_hash=frame_hash,
        screen_size=(20, 10),
        elements=els,
    )
    return SnapshotSigner(KEY, observer_epoch="e" * 64).sign(snap, issued_at=1001.0 + frame_id)


class _FakeObserver:
    def __init__(self, error=None):
        self.error = error

    def observe(self, **kw):
        if self.error:
            raise self.error
        return _attestation()


def _approved(kind="executed"):
    return {"ok": True, "decision": {"kind": kind, "approved": True, "audit_seq": 1}}


def _run(capsys, payload, adapter, *, transport=None, observer=None, sent=None, **kw):
    def _default_transport(host, port, wire, timeout):
        act = wire["action"]
        if act["action"] == "type":
            adapter.values[act["target_element_id"].removeprefix("webview-")] = act["text"]
        elif act["action"] == "click":
            adapter.go_clicked = True
        return _approved()

    gate_transport = transport or _default_transport

    def _spy(host, port, wire, timeout):
        if sent is not None:
            sent.append(wire)
        return gate_transport(host, port, wire, timeout)

    code = run_webview_journey_step(
        json.dumps(payload),
        hwnd=kw.pop("hwnd", 0x100),
        config=load_config(),
        observer_client=observer or _FakeObserver(),
        uia_factory=lambda h: adapter,
        hwnd_resolver=lambda wc, h: h or 0x100,
        transport=_spy,
        env=kw.pop("env", SANDBOX),
        **kw,
    )
    return code, json.loads(capsys.readouterr().out)


def _fill(text=r"C:\Temp\writs-e2e\writs"):
    return {
        "op": "act",
        "expected_frame_id": 7,
        "expected_frame_hash": FRAME_HASH,
        "expected_window_handle": 0x100,
        "action": {"kind": "fill_uia", "control": {"automation_id": "root"}, "text": text},
        "postconditions": [{"control_value_equals": {"automation_id": "root", "text": text}}],
    }


def _click(hwnd=0x100, **extra):
    return {
        "op": "act",
        "expected_frame_id": 7,
        "expected_frame_hash": FRAME_HASH,
        "expected_window_handle": hwnd,
        "action": {"kind": "click_uia", "control": {"automation_id": "go"}},
        **extra,
    }


def _assert_unknown(result, reason):
    code, reply = result
    assert (code, reply["decision"], reply["reason_code"]) == (
        EXIT_OUTCOME_UNKNOWN,
        "outcome_unknown",
        reason,
    )


def test_observe_returns_controls_and_frame_hash(capsys):
    code, reply = _run(capsys, {"op": "observe"}, _FakeAdapter(0x100))
    assert (
        code == 0 and reply["state"]["frame_id"] == 8 and reply["state"]["window_handle"] == 0x100
    )
    assert [c["automation_id"] for c in reply["state"]["controls"]] == ["root", "go"]
    assert reply["observer"] == {"frame_hash": FRAME_HASH, "key_id": "observer-v1"}


def test_assert_env_preflight(capsys):
    adapter = _FakeAdapter(0x100)
    action = {
        "kind": "assert_env",
        "name": "NJCOURTS_WRITS_SANDBOX_ROOT",
        "equals": r"C:\Temp\writs-e2e",
    }
    cond = [{"env_equals": {"NJCOURTS_WRITS_SANDBOX_ROOT": r"C:\Temp\writs-e2e"}}]
    assert (
        _run(capsys, {"op": "act", "action": action, "postconditions": cond}, adapter)[1][
            "decision"
        ]
        == "approved"
    )
    bad = [{"env_equals": {"NJCOURTS_WRITS_SANDBOX_ROOT": "other"}}]
    _assert_unknown(
        _run(capsys, {"op": "act", "action": action, "postconditions": bad}, adapter),
        "postcondition-unverified",
    )
    code, reply = _run(capsys, {"op": "act", "action": action}, adapter, env={})
    assert (code, reply["decision"], reply["reason_code"]) == (1, "refused", "sandbox_env_mismatch")


def test_fill_routes_through_gatekeeper_and_checks_postcondition_readback(capsys):
    adapter = _FakeAdapter(0x100)
    sent = []
    assert _run(capsys, _fill(), adapter, sent=sent)[1]["decision"] == "approved"
    assert adapter.calls == [] and adapter.values["root"] == r"C:\Temp\writs-e2e\writs"
    assert sent[0]["action"] == {
        "action": "type",
        "frame_id": 8,
        "target_element_id": "webview-root",
        "window_handle": 0x100,
        "text": r"C:\Temp\writs-e2e\writs",
    }
    assert sent[0]["webview_window_class"] == "Tauri Window" and sent[0]["webview_hwnd"] == 0x100
    adapter.read_fail_with = WebView2UiaError("bound window is gone")
    _assert_unknown(_run(capsys, _fill(), adapter), "postcondition-unverified")
    adapter.read_fail_with = None
    adapter.values["root"] = r"N:\wrong"
    bad = {
        **_fill(),
        "postconditions": [{"control_value_equals": {"automation_id": "root", "text": "expected"}}],
    }
    _assert_unknown(_run(capsys, bad, adapter), "postcondition-unverified")


@pytest.mark.parametrize(
    "gate_reply",
    [
        {"ok": False, "error": "unauthenticated observer envelope: bad-signature"},
        {"ok": True, "decision": {"kind": "denied", "approved": False}},
        {"ok": True, "decision": {"kind": "postcondition-unverified", "approved": False}},
        {"ok": False, "error": "OSError: audit disk full"},
    ],
)
def test_gatekeeper_refusal_or_unverified_never_retried_blindly(capsys, gate_reply):
    adapter = _FakeAdapter(0x100)
    code, reply = _run(capsys, _fill(), adapter, transport=lambda *a: gate_reply)
    if not gate_reply["ok"] and "error" in gate_reply and "OSError" in gate_reply["error"]:
        assert (code, reply["decision"]) == (EXIT_OUTCOME_UNKNOWN, "outcome_unknown")
    elif gate_reply["ok"] and gate_reply["decision"]["kind"] == "postcondition-unverified":
        assert (code, reply["decision"]) == (EXIT_OUTCOME_UNKNOWN, "outcome_unknown")
    else:
        assert (code, reply["decision"]) == (1, "refused")
    assert adapter.calls == [] and adapter.values["root"] == r"C:\example\old"


def test_lost_gatekeeper_reply_after_mutating_send_is_outcome_unknown(capsys):
    def _lost(*a):
        raise OSError("connection reset by peer")

    adapter = _FakeAdapter(0x100)
    sent = []
    code, reply = _run(capsys, _fill(), adapter, transport=_lost, sent=sent)
    assert code == EXIT_OUTCOME_UNKNOWN and reply["decision"] == "outcome_unknown"
    assert reply["reason_code"].startswith("reply_lost:") and len(sent) == 1
    assert adapter.calls == []


def test_stale_frame_missing_target_and_unavailable_observer_fail_closed(capsys):
    adapter = _FakeAdapter(0x100)
    sent = []
    same_frame = {**_click(), "expected_frame_id": 8}
    code, reply = _run(capsys, same_frame, adapter, sent=sent)
    assert (code, reply["decision"], reply["reason_code"]) == (1, "refused", "frame_changed")
    gone_target = {
        **_click(),
        "action": {"kind": "click_uia", "control": {"automation_id": "gone"}},
    }
    code_t, reply_t = _run(capsys, gone_target, adapter, sent=sent)
    assert (code_t, reply_t["reason_code"]) == (1, "target_changed") and sent == []
    no_frame = {k: v for k, v in _click().items() if k != "expected_frame_id"}
    code2, reply2 = _run(capsys, no_frame, adapter, sent=sent)
    assert (code2, reply2["reason_code"]) == (1, "missing_frame_evidence") and sent == []
    code3, reply3 = _run(
        capsys, _click(), adapter, observer=_FakeObserver(error=ObserverUnavailable("down"))
    )
    assert (code3, reply3["reason_code"]) == (1, "observer_unavailable") and adapter.calls == []


def test_live_observer_service_incrementing_frames_admits_act(capsys):
    from psoperator.perception.webview_snapshot import WebView2SnapshotBuilder
    from psoperator.services.observer import ObserverService

    adapter = _FakeAdapter(0x100)
    capture = SimpleNamespace(grab=lambda: Frame.from_image(1, Image.new("RGB", (20, 10), "white")))
    obs_service = ObserverService(
        capture,
        SnapshotSigner(KEY, observer_epoch="e" * 64),
        webview_builder=WebView2SnapshotBuilder(
            adapter_factory=lambda h: adapter, hwnd_resolver=lambda wc, h: 0x100
        ),
    )
    client = SimpleNamespace(
        observe=lambda **kw: AttestedSnapshot.model_validate(
            obs_service.handle({"version": 2, "op": "observe", **kw})["attestation"]
        )
    )
    pre = client.observe(webview_window_class="Tauri Window", webview_hwnd=0x100)
    req = {
        **_click(),
        "expected_frame_id": pre.snapshot.frame_id,
        "expected_frame_hash": pre.snapshot.frame_hash,
    }
    code, reply = _run(capsys, req, adapter, observer=client)
    assert code == 0 and reply["decision"] == "approved" and adapter.go_clicked is True


def test_dry_run_with_postconditions_fails_closed(capsys):
    adapter = _FakeAdapter(0x100)
    code, reply = _run(capsys, _fill(), adapter, transport=lambda *a: _approved("dry-run"))
    assert (code, reply["decision"], reply["reason_code"]) == (
        EXIT_OUTCOME_UNKNOWN,
        "outcome_unknown",
        "postcondition-unverified",
    )
    assert adapter.values["root"] == r"C:\example\old"
    no_conds = {**_click(), "postconditions": []}
    code2, reply2 = _run(capsys, no_conds, adapter, transport=lambda *a: _approved("dry-run"))
    assert (code2, reply2["decision"], reply2["reason_code"]) == (0, "approved", "dry-run")


@pytest.fixture
def fast_clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(wj.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(wj.time, "sleep", lambda s: now.__setitem__(0, now[0] + max(s, 0.001)))


def test_click_uia_control_present_postcondition(capsys, fast_clock):
    adapter = _FakeAdapter(0x100)
    cond = [{"control_present": {"automation_id": "stop", "enabled": True}}]
    code, reply = _run(capsys, _click(postconditions=cond), adapter)
    assert code == 0 and reply["decision"] == "approved"
    assert adapter.calls == []

    class _DelayedAdapter(_FakeAdapter):
        def __init__(self, hwnd):
            super().__init__(hwnd)
            self.reads = 0

        def controls(self, *, automation_id=None, include_values=True):
            self.reads += 1
            if self.reads < 4:
                return [
                    c
                    for c in [
                        UiaControl(
                            "Edit", "Folder", "root", (1, 2, 3, 4), True, self.values["root"]
                        )
                    ]
                    if automation_id is None or c.automation_id == automation_id
                ]
            return super().controls(automation_id=automation_id, include_values=include_values)

    delayed = _DelayedAdapter(0x100)
    code, reply = _run(capsys, _click(postconditions=cond), delayed)
    assert code == 0 and reply["decision"] == "approved" and delayed.reads >= 4

    adapter = _FakeAdapter(0x100)
    gone = [{"control_present": {"automation_id": "go", "enabled": True}}]
    _assert_unknown(_run(capsys, _click(postconditions=gone), adapter), "postcondition-unverified")
    assert adapter.calls == []

    adapter = _FakeAdapter(0x100)
    adapter.stop_enabled = False
    _assert_unknown(_run(capsys, _click(postconditions=cond), adapter), "postcondition-unverified")

    adapter = _FakeAdapter(0x100)
    adapter.controls_fail_with = WebView2UiaError("UIA tree unreadable")
    _assert_unknown(_run(capsys, _click(postconditions=cond), adapter), "postcondition-unverified")

    adapter = _FakeAdapter(0x100)
    adapter.extra_controls.append(UiaControl("Button", "Stop", "stop", (5, 6, 7, 8), True, None))
    _assert_unknown(_run(capsys, _click(postconditions=cond), adapter), "postcondition-unverified")


def test_fill_uia_control_present_and_enabled_variants(capsys, fast_clock):
    adapter = _FakeAdapter(0x100)
    combined = [
        {"control_value_equals": {"automation_id": "root", "text": r"C:\Temp\writs-e2e\writs"}},
        {"control_present": {"automation_id": "root"}},
    ]
    assert (
        _run(capsys, {**_fill(), "postconditions": combined}, adapter)[1]["decision"] == "approved"
    )

    missing = {**_fill(), "postconditions": [{"control_present": {"automation_id": "gone"}}]}
    _assert_unknown(_run(capsys, missing, _FakeAdapter(0x100)), "postcondition-unverified")

    disabled = _FakeAdapter(0x100)
    disabled.stop_enabled = False
    only_enabled = {**_click(), "postconditions": [{"control_present": {"automation_id": "stop"}}]}
    assert _run(capsys, only_enabled, disabled)[1]["decision"] == "approved"

    want_disabled = {
        **_click(),
        "postconditions": [{"control_present": {"automation_id": "stop", "enabled": False}}],
    }
    assert _run(capsys, want_disabled, disabled)[1]["decision"] == "approved"

    reply, code = wj._check_postconditions(adapter, [{"env_equals": {"A": "B"}}])
    assert code == EXIT_OUTCOME_UNKNOWN and reply["reason_code"] == "postcondition-unverified"


@pytest.mark.parametrize(
    "payload",
    [
        {**_fill("x"), "postconditions": {"bad": 1}},
        {**_fill("x"), "postconditions": [{"kind": "frame_changed"}]},
        {**_fill("x"), "postconditions": [{"control_value_equals": {"automation_id": None}}]},
        {**_fill("x"), "postconditions": [{"env_equals": {"MODE": "test"}}]},
        {**_fill("x"), "postconditions": [{"control_present": {"automation_id": "root"}}] * 17},
        _click(postconditions=[{"control_value_equals": {"automation_id": "root", "text": "x"}}]),
        _click(
            postconditions=[{"env_equals": {"NJCOURTS_WRITS_SANDBOX_ROOT": r"C:\Temp\writs-e2e"}}]
        ),
        _click(postconditions=[{"control_present": {"automation_id": ""}}]),
        _click(postconditions=[{"control_present": {}}]),
        _click(postconditions=[{"control_present": {"enabled": True}}]),
        _click(postconditions=[{"control_present": {"automation_id": "stop", "enabled": "yes"}}]),
        _click(postconditions=[{"control_present": {"automation_id": "stop", "enabled": 1}}]),
        _click(postconditions=[{"control_present": {"automation_id": "stop", "enabled": None}}]),
        _click(postconditions=[{"control_present": {"automation_id": "stop", "extra": 1}}]),
        {
            "op": "act",
            "action": {"kind": "assert_env", "name": "A", "equals": "B"},
            "postconditions": [{"control_present": {"automation_id": "stop"}}],
        },
        _click(hwnd=True),
        _click(hwnd=0x999),
        _click(hwnd=None),
        {**_fill("x"), "action": {"kind": "fill_uia", "control": {"automation_id": " root "}}},
    ],
)
def test_malformed_postconditions_and_handles_refuse_before_write(capsys, payload):
    adapter = _FakeAdapter(0x100)
    sent = []
    code, reply = _run(capsys, payload, adapter, sent=sent)
    assert (code, reply["decision"]) == (1, "refused") and adapter.calls == [] and sent == []


def test_cli_stdin_wiring_and_empty_class_fails_closed(monkeypatch):
    seen = {}

    def _fake_bridge(raw, *, window_class, hwnd):
        if not window_class:
            raise WebView2UiaError("empty class")
        seen.update(raw=raw, window_class=window_class, hwnd=hwnd)
        print('{"decision": "approved"}')
        return 0

    monkeypatch.setattr(wj, "run_webview_journey_step", _fake_bridge)
    monkeypatch.setattr("sys.stdin", io.StringIO('{"op": "observe"}'))
    args = [
        "journey-step",
        "--request",
        "-",
        "--webview-window-class",
        "Tauri Window",
        "--webview-hwnd",
        "256",
    ]
    assert cli.main(args) == 0 and seen["hwnd"] == 256 and seen["window_class"] == "Tauri Window"
    with pytest.raises(WebView2UiaError, match="empty class"):
        cli.main(["journey-step", "--request", "{}", "--webview-window-class", ""])
