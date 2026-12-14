"""BrowserCdpExecutor + T2 form-fill risk floor + browser_cdp_port journey-step wiring."""

from __future__ import annotations

import json
import time

import pytest

from psoperator import cli
from psoperator.common.attestation import AttestationKey, AttestationKeyring, SnapshotSigner
from psoperator.common.schema import PerceptionSnapshot, UIElementRef
from psoperator.config import load_config
from psoperator.gatekeeper.attestation_gate import AttestationGate
from psoperator.gatekeeper.browser_executor import BrowserCdpExecutor
from psoperator.gatekeeper.gatekeeper import Gatekeeper
from psoperator.gatekeeper.risk import ActionContext, RiskTier, classify
from psoperator.perception.browser_dom import EXTRACT_DOM_SCRIPT, LOCATOR_JS
from psoperator.perception.capture import Frame
from psoperator.runtime.actions import Action, ActionKind
from psoperator.runtime.freshness import FreshnessTracker
from psoperator.services.executor import build_executor
from psoperator.services.gatekeeper import GatekeeperService

EPOCH = "e" * 64
KEY = AttestationKey("observer-v1", b"s" * 32)


class _FakeCdp:
    def __init__(self, elements=None, act_result=None, fail_on_act=False):
        self.target_url = "https://portal.example/form"
        self.elements = elements or [
            {"role": "textbox", "name": "Case number", "x": 1, "y": 1, "w": 10, "h": 10},
            {"role": "button", "name": "Search", "x": 20, "y": 1, "w": 10, "h": 10},
        ]
        self.act_result = act_result if act_result is not None else {"ok": True}
        self.fail_on_act = fail_on_act
        self.closed = False

    def evaluate(self, expr):
        if expr == EXTRACT_DOM_SCRIPT:
            return {"url": self.target_url, "elements": self.elements}
        assert LOCATOR_JS.splitlines()[1].strip() in expr
        if self.fail_on_act:
            raise RuntimeError("socket reset after dispatch")
        return self.act_result

    def close(self):
        self.closed = True


def test_executor_click_and_fill_resolve_live_dom_without_echoing_text():
    fake = _FakeCdp()
    ex = BrowserCdpExecutor(cdp_port=9222, cdp_factory=lambda port: fake)
    out = ex.execute(Action(ActionKind.CLICK, 1, target_element_id="browser-1"))
    assert out == "browser-cdp clicked button" and fake.closed
    out = ex.execute(Action(ActionKind.TYPE, 1, target_element_id="browser-0", text="secret-case"))
    assert out == "browser-cdp filled textbox (11 chars)" and "secret-case" not in out


@pytest.mark.parametrize(
    ("action", "unverified"),
    [
        (Action(ActionKind.CLICK, 1, target_element_id="browser-9"), False),
        (Action(ActionKind.TYPE, 1, target_element_id="browser-1", text="x"), False),
        (Action(ActionKind.KEY, 1, target_element_id="browser-0", keys=("enter",)), False),
        (Action(ActionKind.CLICK, 1, target_element_id="native-0"), False),
        (Action(ActionKind.TYPE, 1, target_element_id="browser-0", text="x"), True),
    ],
)
def test_executor_failures_and_unverified_mapping(action, unverified):
    fake = _FakeCdp(fail_on_act=unverified)
    ex = BrowserCdpExecutor(cdp_port=9222, cdp_factory=lambda port: fake)
    with pytest.raises(Exception) as exc:
        ex.execute(action)
    assert bool(getattr(exc.value, "unverified", False)) is unverified


def test_risk_floor_browser_fill_is_t2_and_portal_submit_is_t3():
    fill = Action(ActionKind.TYPE, 1, target_element_id="browser-0", text="hello")
    assert (
        classify(fill, ActionContext(target_text="textbox: Case number")).tier
        is RiskTier.T2_SENSITIVE
    )
    click = Action(ActionKind.CLICK, 1, target_element_id="browser-1")
    assert (
        classify(click, ActionContext(target_text="button: Search")).tier is RiskTier.T1_REVERSIBLE
    )
    assert (
        classify(click, ActionContext(target_text="button: Submit")).tier is RiskTier.T2_SENSITIVE
    )
    assert (
        classify(click, ActionContext(target_text="button: portal_submit")).tier
        is RiskTier.T3_DESTRUCTIVE
    )
    assert (
        classify(click, ActionContext(target_text="button: submit_form")).tier
        is RiskTier.T2_SENSITIVE
    )
    for label in ("button: portalSubmit", "button: portal-submit"):
        assert classify(click, ActionContext(target_text=label)).tier is RiskTier.T3_DESTRUCTIVE
    pw = Action(ActionKind.TYPE, 1, target_element_id="browser-0", text="hunter2")
    assert (
        classify(pw, ActionContext(target_text="textbox(password): Access code")).tier
        is RiskTier.T3_DESTRUCTIVE
    )


def test_executor_single_pass_payload_attested_label_and_unverified_click():
    fake = _FakeCdp(
        [{"role": "textbox", "name": "Case __TEXT__", "x": 1, "y": 1, "w": 10, "h": 10}]
    )
    seen = []
    orig_eval = fake.evaluate

    def _eval(expr):
        if expr != EXTRACT_DOM_SCRIPT:
            seen.append(expr)
        return orig_eval(expr)

    fake.evaluate = _eval
    ex = BrowserCdpExecutor(cdp_port=9222, cdp_factory=lambda port: fake)
    ex.execute(
        Action(
            ActionKind.TYPE,
            1,
            target_element_id="browser-0",
            text='"+alert(1)+"',
            expected_label="textbox: Case __TEXT__",
        )
    )
    assert seen[0].count("const req = ") == 1 and '"name": "Case __TEXT__"' in seen[0]
    with pytest.raises(Exception) as swapped:
        ex.execute(
            Action(
                ActionKind.CLICK, 1, target_element_id="browser-0", expected_label="button: Delete"
            )
        )
    assert not getattr(swapped.value, "unverified", False)
    fake.act_result = None
    with pytest.raises(Exception) as nav:
        ex.execute(Action(ActionKind.CLICK, 1, target_element_id="browser-0"))
    assert getattr(nav.value, "unverified", False) is True


def test_executor_service_accepts_gatekeeper_label_after_hmac(private):
    import json as _json
    import time as _time

    from psoperator.common.auth import load_or_create_secret, sign_payload
    from psoperator.gatekeeper.executor import DryRunExecutor
    from psoperator.services.executor import ExecutorService

    secret = load_or_create_secret(private.home / "ipc.secret")
    body = {
        "action": Action(
            ActionKind.CLICK, 1, target_element_id="browser-0", expected_label="button: Search"
        ).to_dict(),
        "issued_at": _time.time(),
        "nonce": "n-label",
    }
    resp = ExecutorService(DryRunExecutor(), secret).handle(
        {"body": body, "signature": sign_payload(secret, body)}
    )
    assert resp["ok"] is True
    from psoperator.runtime.actions import parse_action

    assert (
        parse_action(_json.dumps(body["action"]), trusted_executor=True).expected_label
        == "button: Search"
    )
    with pytest.raises(ValueError, match="expected_label"):
        parse_action(_json.dumps(body["action"]))
    for label in ("textbox: userPassword", "textbox: PINCode", "textbox: user_ssn"):
        assert (
            classify(
                Action(ActionKind.TYPE, 1, target_element_id="browser-0", text="x"),
                ActionContext(target_text=label),
            ).tier
            is RiskTier.T3_DESTRUCTIVE
        )


def test_planner_cannot_forge_expected_label(monkeypatch, capsys):
    now = time.time()
    frame = Frame.from_image(2, __import__("PIL.Image", fromlist=["Image"]).new("RGB", (20, 10)))
    snap = PerceptionSnapshot(
        frame_id=2, captured_at=now, frame_hash=frame.sha256, screen_size=(20, 10)
    )
    env = SnapshotSigner(KEY, observer_epoch=EPOCH).sign(snap, issued_at=now)

    class _Obs:
        def __init__(self, *a, **k):
            pass

        def observe(self, **k):
            return env

    monkeypatch.setattr("psoperator.cli.ObserverClient", _Obs)
    monkeypatch.setattr(
        "psoperator.runtime.service_loop._send_and_recv",
        lambda *a: pytest.fail("gatekeeper called"),
    )
    req = json.dumps(
        {
            "op": "act",
            "expected_frame_id": 1,
            "expected_frame_hash": frame.sha256,
            "action": {
                "kind": "click",
                "target_element_id": "browser-0",
                "expected_label": "button: Delete",
            },
        }
    )
    assert cli.main(["journey-step", "--request", req, "--browser-cdp-port", "9222"]) == 1
    assert "expected_label" in capsys.readouterr().out


def test_build_executor_browser_cdp_requires_port():
    with pytest.raises(ValueError):
        build_executor("browser-cdp", port="auto", baudrate=None)
    ex = build_executor("browser-cdp", port="auto", baudrate=None, browser_cdp_port=9222)
    assert isinstance(ex, BrowserCdpExecutor)


def test_gatekeeper_service_browser_post_observer_and_audit_redaction(tmp_path):
    now = time.time()
    signer = SnapshotSigner(KEY, observer_epoch=EPOCH)
    pre_frame = Frame.from_image(
        1, __import__("PIL.Image", fromlist=["Image"]).new("RGB", (80, 60))
    )
    snap = PerceptionSnapshot(
        frame_id=1,
        captured_at=now,
        frame_hash=pre_frame.sha256,
        screen_size=(80, 60),
        elements=(
            UIElementRef(
                element_id="browser-0",
                frame_id=1,
                label="textbox: Case number",
                bbox=(1, 1, 10, 10),
                control_type="textbox",
                source="a11y",
            ),
        ),
    )
    env = signer.sign(snap, issued_at=now)
    calls = []

    class _Deny:
        name = "deny"

        def request(self, req, timeout_s=120.0):
            return False

    cfg = load_config(audit_log_path=tmp_path / "audit.jsonl", kill_switch_path=tmp_path / "STOP")
    gk = Gatekeeper(cfg, FreshnessTracker(), _Deny(), post_observer=None)
    service = GatekeeperService(
        gk,
        gk._freshness,
        AttestationGate(AttestationKeyring([KEY]), expected_epoch=EPOCH, clock=lambda: now),
        browser_observer=lambda port: calls.append(port) or snap,
        browser_port=9222,
    )
    req = {
        "action": {
            "action": "type",
            "frame_id": 1,
            "target_element_id": "browser-0",
            "text": "secret",
        },
        "attestation": env.model_dump(mode="json"),
        "browser_cdp_port": 9222,
    }
    resp = service.handle(req)
    assert resp["ok"] and resp["decision"]["risk_tier"] == 2
    assert (
        "secret" not in json.dumps(resp) and "secret" not in (tmp_path / "audit.jsonl").read_text()
    )
    # Without browser_cdp_port, a browser target is refused before execution.
    el2 = snap.elements[0].model_copy(update={"frame_id": 2})
    snap2 = snap.model_copy(update={"frame_id": 2, "elements": (el2,)})
    env2 = SnapshotSigner(KEY, observer_epoch=EPOCH).sign(snap2, issued_at=now)
    bad = {
        "action": {"action": "click", "frame_id": 2, "target_element_id": "browser-0"},
        "attestation": env2.model_dump(mode="json"),
    }
    resp2 = service.handle(bad)
    assert resp2["ok"] is False and "browser_cdp_port" in resp2["error"] and calls == []
    el3 = snap.elements[0].model_copy(update={"frame_id": 3})
    snap3 = snap.model_copy(update={"frame_id": 3, "elements": (el3,)})
    env3 = SnapshotSigner(KEY, observer_epoch=EPOCH).sign(snap3, issued_at=now)
    wrong_port = {
        "action": {"action": "click", "frame_id": 3, "target_element_id": "browser-0"},
        "attestation": env3.model_dump(mode="json"),
        "browser_cdp_port": 9333,
    }
    resp3 = service.handle(wrong_port)
    assert resp3["ok"] is False and "browser_cdp_port" in resp3["error"] and calls == []


def test_cli_run_executor_browser_cdp_guards(private, monkeypatch):
    monkeypatch.setenv("PSOPERATOR_IPC_SECRET_PATH", str(private.home / "ipc.secret"))
    assert cli.main(["executor", "--backend", "browser-cdp"]) == 2
    assert (
        cli.main(
            [
                "executor",
                "--backend",
                "browser-cdp",
                "--browser-cdp-port",
                "9222",
                "--focus-hwnd",
                "5",
            ]
        )
        == 2
    )
    seen = {}
    monkeypatch.setattr(cli, "serve_executor", lambda *a, **k: seen.update(args=a))
    assert cli.main(["executor", "--backend", "browser-cdp", "--browser-cdp-port", "9222"]) == 0
    assert seen["args"][2].name == "browser-cdp"


def test_executor_allowlist_accepts_full_page_url_with_path():
    from psoperator.perception.browser_dom import EXTRACT_DOM_SCRIPT as _EXTRACT

    class _PageCdp:
        target_url = "https://portal.example/case/123"

        def evaluate(self, expr):
            if expr == _EXTRACT:
                return {
                    "url": self.target_url,
                    "elements": [
                        {"role": "button", "name": "Go", "x": 1, "y": 1, "w": 10, "h": 10}
                    ],
                }
            return {"ok": True}

        def close(self):
            pass

    ex = BrowserCdpExecutor(
        cdp_port=9222,
        cdp_factory=lambda port: _PageCdp(),
        allowed_origins=["https://portal.example"],
    )
    assert (
        ex.execute(Action(ActionKind.CLICK, 1, target_element_id="browser-0"))
        == "browser-cdp clicked button"
    )
    bad = BrowserCdpExecutor(
        cdp_port=9222,
        cdp_factory=lambda port: _PageCdp(),
        allowed_origins=["https://other.example"],
    )
    from psoperator.perception.browser_dom import BrowserDomError

    with pytest.raises(BrowserDomError, match="allowlist"):
        bad.execute(Action(ActionKind.CLICK, 1, target_element_id="browser-0"))
