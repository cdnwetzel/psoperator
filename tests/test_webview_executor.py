"""R-303 WebView2UiaExecutor + GatekeeperService WebView2 post-observation."""

from __future__ import annotations

import time

import pytest

from psoperator.common.attestation import AttestationKey, AttestationKeyring, SnapshotSigner
from psoperator.common.auth import load_or_create_secret
from psoperator.common.schema import PerceptionSnapshot, UIElementRef
from psoperator.config import load_config
from psoperator.gatekeeper import remote_executor
from psoperator.gatekeeper.approval import AutoApprove
from psoperator.gatekeeper.attestation_gate import AttestationGate
from psoperator.gatekeeper.gatekeeper import DecisionKind, Gatekeeper
from psoperator.gatekeeper.remote_executor import ExecutionUnverifiedError, RemoteExecutor
from psoperator.gatekeeper.webview_executor import WebView2UiaExecutor, automation_id_of
from psoperator.perception.capture import Frame
from psoperator.perception.webview_uia import WebView2UiaError
from psoperator.runtime.actions import Action, ActionKind
from psoperator.runtime.freshness import FreshnessTracker
from psoperator.services.executor import ExecutorService, build_executor
from psoperator.services.gatekeeper import GatekeeperService

EPOCH = "e" * 64
KEY = AttestationKey("observer-v1", b"s" * 32)
HWND = 0x100


class _FakeUia:
    def __init__(self, hwnd):
        self.hwnd = hwnd
        self.calls = []
        self.fail_with = None

    def fill(self, aid, text):
        self.calls.append(("fill", aid, text))
        if self.fail_with:
            raise self.fail_with
        import hashlib

        return hashlib.sha256(text.encode()).hexdigest()

    def click(self, aid):
        self.calls.append(("click", aid))
        if self.fail_with:
            raise self.fail_with


def _executor(fake):
    return WebView2UiaExecutor(
        hwnd_resolver=lambda wc, hwnd: hwnd,
        adapter_factory=lambda hwnd: fake,
    )


def test_automation_id_of_strict():
    assert automation_id_of("webview-root") == "root"
    for bad in (None, "", "root", "webview-", "webview- root", "webview-" + "x" * 121):
        assert automation_id_of(bad) is None


def test_executor_fill_hashes_text_and_clicks():
    fake = _FakeUia(HWND)
    ex = _executor(fake)
    secret_text = r"C:\Temp\writs-e2e\writs"
    out = ex.execute(
        Action(
            ActionKind.TYPE,
            1,
            target_element_id="webview-root",
            window_handle=HWND,
            text=secret_text,
        )
    )
    assert fake.calls == [("fill", "root", secret_text)]
    assert secret_text not in out and "text sha256=" in out
    out = ex.execute(
        Action(ActionKind.CLICK, 1, target_element_id="webview-go", window_handle=HWND)
    )
    assert fake.calls[-1] == ("click", "go") and out == "webview-uia clicked go"


@pytest.mark.parametrize(
    "action",
    [
        Action(ActionKind.CLICK, 1, target_element_id="webview-go"),
        Action(ActionKind.CLICK, 1, target_element_id="a11y-1", window_handle=HWND),
        Action(
            ActionKind.KEY, 1, target_element_id="webview-go", window_handle=HWND, keys=("enter",)
        ),
    ],
)
def test_executor_refuses_unbound_or_unsupported_actions(action):
    fake = _FakeUia(HWND)
    with pytest.raises((ValueError, WebView2UiaError)):
        _executor(fake).execute(action)
    assert fake.calls == []


def test_build_executor_webview_uia():
    assert isinstance(
        build_executor("webview-uia", port="auto", baudrate=None), WebView2UiaExecutor
    )


def test_unverified_write_propagates_executor_to_gatekeeper(private, monkeypatch):
    secret = load_or_create_secret(private.home / "ipc.secret")
    fake = _FakeUia(HWND)
    fake.fail_with = WebView2UiaError("SetValue failed", unverified=True)
    service = ExecutorService(_executor(fake), secret, allow_unverified_focus=True)
    body = {
        "action": Action(
            ActionKind.TYPE, 1, target_element_id="webview-root", window_handle=HWND, text="abc"
        ).to_dict(),
        "issued_at": time.time(),
        "nonce": "n1",
    }
    from psoperator.common.auth import sign_payload

    resp = service.handle({"body": body, "signature": sign_payload(secret, body)})
    assert resp["ok"] is False and resp["unverified"] is True
    monkeypatch.setattr(remote_executor, "request", lambda *a, **k: resp)
    with pytest.raises(ExecutionUnverifiedError):
        RemoteExecutor("127.0.0.1", 8766, secret).execute(
            Action(
                ActionKind.TYPE, 1, target_element_id="webview-root", window_handle=HWND, text="abc"
            )
        )


def _element(element_id: str, frame_id: int, label: str = "Go") -> UIElementRef:
    return UIElementRef(
        element_id=element_id,
        frame_id=frame_id,
        label=label,
        bbox=(10, 10, 20, 10),
        control_type="Button",
        source="a11y",
    )


def _snapshot(
    frame_id: int, element_id: str = "webview-go", *, captured_at: float
) -> PerceptionSnapshot:
    frame = Frame.from_image(
        frame_id, __import__("PIL.Image", fromlist=["Image"]).new("RGB", (80, 60))
    )
    return PerceptionSnapshot(
        frame_id=frame_id,
        captured_at=captured_at,
        frame_hash=frame.sha256,
        screen_size=(80, 60),
        elements=(_element(element_id, frame_id),),
    )


class _RecordingExecutor:
    name = "recording"
    unverified = False

    def __init__(self, fail: bool = False):
        self.actions = []
        self._fail = fail

    def execute(self, action):
        self.actions.append(action)
        if self._fail:
            raise ExecutionUnverifiedError("unverified")
        return "ok"


def _service(tmp_path, *, with_webview_observer=True, fail=False):
    now = time.time()
    signer = SnapshotSigner(KEY, observer_epoch=EPOCH)
    env = signer.sign(_snapshot(1, captured_at=now), issued_at=now)
    after = _snapshot(2, "webview-stop", captured_at=now + 0.1)
    config = load_config(
        audit_log_path=tmp_path / "audit.jsonl",
        risk_policy_path=tmp_path / "policy.json",
        kill_switch_path=tmp_path / "STOP",
    )
    executor = _RecordingExecutor(fail=fail)
    calls = []

    def _wv_observer(window_class, hwnd):
        calls.append((window_class, hwnd))
        return after

    freshness = FreshnessTracker()
    gk = Gatekeeper(
        config,
        freshness,
        AutoApprove(),
        executor,
        post_observer=lambda: _snapshot(2, "native-only", captured_at=now + 0.1),
    )
    gate = AttestationGate(AttestationKeyring([KEY]), expected_epoch=EPOCH, clock=lambda: now)
    service = GatekeeperService(
        gk,
        freshness,
        gate,
        webview_observer=_wv_observer if with_webview_observer else None,
    )
    return service, env, executor, calls


def _webview_req(env, **extra):
    return {
        "action": {
            "action": "click",
            "frame_id": 1,
            "target_element_id": "webview-go",
            "window_handle": HWND,
        },
        "attestation": env.model_dump(mode="json"),
        "webview_window_class": "Tauri Window",
        "webview_hwnd": HWND,
        **extra,
    }


def test_gatekeeper_service_uses_webview_post_observer(tmp_path):
    service, env, executor, calls = _service(tmp_path)
    resp = service.handle(
        _webview_req(env, postconditions=[{"kind": "element_present", "value": "webview-stop"}])
    )
    assert resp["ok"] and resp["decision"]["approved"]
    assert resp["decision"]["postcondition_result"] == "passed"
    assert calls == [("Tauri Window", HWND)] and len(executor.actions) == 1


@pytest.mark.parametrize(
    "kw",
    [
        {"with_webview_observer": False},
        {"with_webview_observer": True},
    ],
)
def test_gatekeeper_service_refuses_webview_target_without_observer_or_mismatched_hwnd(
    tmp_path, kw
):
    service, env, executor, calls = _service(tmp_path, **kw)
    if kw["with_webview_observer"]:
        resp = service.handle(_webview_req(env, webview_hwnd=0x999))
    else:
        resp = service.handle(_webview_req(env))
    assert resp["ok"] is False and "WebView2" in resp["error"]
    assert executor.actions == [] and calls == []


def test_gatekeeper_service_forged_envelope_never_reaches_webview_observer(tmp_path):
    from psoperator.common.attestation import AttestationKey as _K

    service, env, executor, calls = _service(tmp_path)
    now = time.time()
    bad = SnapshotSigner(_K("observer-v1", b"x" * 32), observer_epoch=EPOCH).sign(
        _snapshot(1, captured_at=now), issued_at=now
    )
    resp = service.handle(_webview_req(bad))
    assert resp["ok"] is False and resp["reason"] == "bad-signature"
    assert executor.actions == [] and calls == []


def test_gatekeeper_unverified_executor_maps_to_postcondition_unverified(tmp_path):
    service, env, executor, _ = _service(tmp_path, fail=True)
    resp = service.handle(_webview_req(env))
    assert resp["decision"]["kind"] == DecisionKind.POSTCONDITION_UNVERIFIED.value
    assert not resp["decision"]["approved"]
    assert resp["decision"]["postcondition_result"] == "failed:executor-unverified"
