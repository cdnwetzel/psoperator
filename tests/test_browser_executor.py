"""BrowserCdpExecutor + T2 form-fill risk floor + browser_cdp_port journey-step wiring."""

from __future__ import annotations

import pytest

from psoperator.common.attestation import AttestationKey
from psoperator.gatekeeper.browser_executor import BrowserCdpExecutor
from psoperator.gatekeeper.risk import ActionContext, RiskTier, classify
from psoperator.perception.browser_dom import EXTRACT_DOM_SCRIPT, LOCATOR_JS
from psoperator.runtime.actions import Action, ActionKind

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
