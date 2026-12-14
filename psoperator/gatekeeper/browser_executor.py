"""Element-bound loopback browser CDP executor behind ExecutorService (Rank 11).

Resolves an attested ``browser-<index>`` target against the live DOM over
loopback CDP immediately before dispatch and verifies its ``expected_label``
(role + accessible name) matches the gatekeeper-attested element, so DOM shifts
cannot swap in a more sensitive target. Pre-dispatch failures refuse cleanly;
any error or ambiguous reply after dispatch raises ``unverified=True`` (exit 3).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable

from psoperator.perception.browser_cdp import LoopbackCdp
from psoperator.perception.browser_dom import (
    DOM_SELECTOR_JS,
    EXTRACT_DOM_SCRIPT,
    LOCATOR_JS,
    BrowserDomError,
    BrowserTransport,
)
from psoperator.runtime.actions import Action, ActionKind
from psoperator.runtime.transport_probe import OriginGuard, canonical_origin, origin_of_url

_ELEMENT_RE = re.compile(r"^browser-([0-9]+)$")
_FILLABLE_ROLES = frozenset({"textbox", "combobox"})

_ACT_SCRIPT = """
(() => {
  const req = __PAYLOAD__;
  __LOCATOR__
  const matches = [];
  for (const el of document.querySelectorAll(__SELECTOR__)) {
    const r = el.getBoundingClientRect();
    const role = roleOf(el);
    const hidden = el.getAttribute('aria-hidden') === 'true';
    if (r.width <= 0 || r.height <= 0 || el.disabled || hidden) continue;
    const name = nameOf(el, role).slice(0, 96);
    const same = role === req.target.role && name === req.target.name
      && labelOf(el, role, name) === req.expected_label;
    if (same) matches.push(el);
  }
  if (matches.length !== 1 || location.origin !== req.origin)
    return {ok: false, reason: 'target-changed'};
  const el = matches[0];
  if (req.kind === 'click') {
    el.click();
    return {ok: true};
  }
  el.focus();
  if (el.isContentEditable && !['INPUT', 'TEXTAREA', 'SELECT'].includes(tagOf(el))) {
    el.textContent = req.text;
    el.dispatchEvent(new Event('input', {bubbles: true}));
    return {ok: norm(el.textContent) === norm(req.text)};
  }
  const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype
    : el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  const desc = Object.getOwnPropertyDescriptor(proto, 'value');
  if (desc && desc.set) desc.set.call(el, req.text); else el.value = req.text;
  el.dispatchEvent(new Event('input', {bubbles: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  return {ok: el.value === req.text};
})()
""".replace("__LOCATOR__", LOCATOR_JS)


def _label_of(target: dict) -> str:
    role, name = target.get("role"), target.get("name")
    if target.get("input_type") == "password":
        return f"{role}(password): {name}"
    return f"{role}: {name}"


class BrowserCdpExecutor:
    name = "browser-cdp"

    def __init__(
        self,
        *,
        cdp_port: int,
        cdp_factory: Callable[[int], BrowserTransport] = LoopbackCdp.attach,
        origin_guard: OriginGuard | None = None,
        allowed_origins: Iterable[str] = (),
    ) -> None:
        if type(cdp_port) is not int or not 1 <= cdp_port <= 65535:
            raise ValueError("cdp_port must be an integer in 1..65535")
        self._cdp_port = cdp_port
        self._cdp_factory = cdp_factory
        self._origin_guard = origin_guard
        self._allowed_origins = frozenset(canonical_origin(o) for o in allowed_origins)

    def _check_origin(self, url: str) -> None:
        if self._origin_guard is not None:
            if not url:
                raise BrowserDomError("browser target URL unavailable for origin check")
            self._origin_guard.check(url, kind="browser-act")
        try:
            origin = origin_of_url(url)
        except ValueError as exc:
            raise BrowserDomError(f"invalid browser page URL: {exc}") from exc
        if self._allowed_origins and origin not in self._allowed_origins:
            raise BrowserDomError("browser origin outside executor allowlist")

    def execute(self, action: Action) -> str:
        match = _ELEMENT_RE.fullmatch(action.target_element_id or "")
        if match is None:
            raise ValueError("browser-cdp requires a browser-<index> element target")
        index = int(match.group(1))
        if action.kind is ActionKind.TYPE and (action.text is None or len(action.text) > 10_000):
            raise ValueError("browser-cdp fill requires text of at most 10,000 characters")
        cdp = self._cdp_factory(self._cdp_port)
        try:
            self._check_origin(cdp.target_url)
            raw = cdp.evaluate(EXTRACT_DOM_SCRIPT)
            if isinstance(raw, dict):
                self._check_origin(raw.get("url") or "")
            elements = raw.get("elements") if isinstance(raw, dict) else None
            if not isinstance(elements, list) or not 0 <= index < len(elements):
                raise BrowserDomError(f"browser target browser-{index} is absent from live DOM")
            target = elements[index]
            if not isinstance(target, dict) or (
                action.expected_label is not None and _label_of(target) != action.expected_label
            ):
                raise BrowserDomError("browser target changed since attestation")
            if action.kind is ActionKind.CLICK:
                kind = "click"
            elif action.kind is ActionKind.TYPE and target.get("role") in _FILLABLE_ROLES:
                kind = "fill"
            else:
                role = target.get("role")
                raise BrowserDomError(
                    f"unsupported browser action {action.kind.value!r} for {role!r}"
                )
            payload = json.dumps(
                {
                    "target": {"role": target["role"], "name": target["name"]},
                    "text": action.text if kind == "fill" else "",
                    "kind": kind,
                    "expected_label": _label_of(target),
                    "origin": raw.get("url", "").split("/", 3)[:3]
                    and "/".join(raw.get("url", "").split("/", 3)[:3]),
                }
            )
            script = _ACT_SCRIPT.replace("__SELECTOR__", json.dumps(DOM_SELECTOR_JS)).replace(
                "__PAYLOAD__", payload
            )
            try:
                result = cdp.evaluate(script)
            except Exception as exc:
                raise BrowserDomError(
                    f"browser {kind} outcome unverified", unverified=True
                ) from exc
            if isinstance(result, dict) and result.get("reason") == "target-changed":
                raise BrowserDomError(f"browser {kind} target changed before dispatch")
            if not isinstance(result, dict) or result.get("ok") is not True:
                raise BrowserDomError(f"browser {kind} outcome unverified", unverified=True)
            if kind == "click":
                return f"browser-cdp clicked {target['role']}"
            return f"browser-cdp filled {target['role']} ({len(action.text or '')} chars)"
        finally:
            cdp.close()
