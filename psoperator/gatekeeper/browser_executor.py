"""Element-bound loopback browser CDP executor behind ExecutorService (Rank 11).

Resolves an attested ``browser-<index>`` target against the live DOM over
loopback CDP immediately before dispatch. Pre-dispatch failures (off-allowlist
origin, missing target) refuse cleanly; any error after the mutating script is
sent raises with ``unverified=True`` so the gatekeeper surfaces exit 3
(``outcome_unknown``) rather than inviting a duplicate submit.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable

from psoperator.perception.browser_cdp import LoopbackCdp
from psoperator.perception.browser_dom import (
    EXTRACT_DOM_SCRIPT,
    LOCATOR_JS,
    BrowserDomError,
    BrowserTransport,
)
from psoperator.runtime.actions import Action, ActionKind
from psoperator.runtime.transport_probe import OriginGuard

_ELEMENT_RE = re.compile(r"^browser-([0-9]+)$")
_FILLABLE_ROLES = frozenset({"textbox", "combobox"})

_ACT_SCRIPT = """
(() => {
  const want = __TARGET__;
  const text = __TEXT__;
  const kind = __KIND__;
  __LOCATE__
  const matches = [];
  for (const el of document.querySelectorAll('button, a[href], input, textarea, select, [role]')) {
    const r = el.getBoundingClientRect();
    const role = roleOf(el);
    const hidden = el.getAttribute('aria-hidden') === 'true';
    if (r.width <= 0 || r.height <= 0 || el.disabled || hidden) continue;
    if (role === want.role && nameOf(el, role) === want.name) matches.push(el);
  }
  if (matches.length !== 1) return {ok: false, reason: 'target-changed'};
  const el = matches[0];
  if (kind === 'click') {
    el.click();
    return {ok: true};
  }
  el.focus();
  const proto = el instanceof HTMLTextAreaElement
    ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const desc = Object.getOwnPropertyDescriptor(proto, 'value');
  if (desc && desc.set) desc.set.call(el, text); else el.value = text;
  el.dispatchEvent(new Event('input', {bubbles: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  return {ok: el.value === text};
})()
"""


class BrowserCdpExecutor:
    name = "browser-cdp"

    def __init__(
        self,
        *,
        cdp_port: int,
        cdp_factory: Callable[[int], BrowserTransport] = LoopbackCdp.attach,
        origin_guard: OriginGuard | None = None,
    ) -> None:
        if type(cdp_port) is not int or not 1 <= cdp_port <= 65535:
            raise ValueError("cdp_port must be an integer in 1..65535")
        self._cdp_port = cdp_port
        self._cdp_factory = cdp_factory
        self._origin_guard = origin_guard

    def execute(self, action: Action) -> str:
        match = _ELEMENT_RE.fullmatch(action.target_element_id or "")
        if match is None:
            raise ValueError("browser-cdp requires a browser-<index> element target")
        index = int(match.group(1))
        if action.kind is ActionKind.TYPE and (action.text is None or len(action.text) > 10_000):
            raise ValueError("browser-cdp fill requires text of at most 10,000 characters")
        cdp = self._cdp_factory(self._cdp_port)
        try:
            if self._origin_guard is not None:
                self._origin_guard.check(cdp.target_url, kind="browser-act")
            raw = cdp.evaluate(EXTRACT_DOM_SCRIPT)
            elements = raw.get("elements") if isinstance(raw, dict) else None
            if not isinstance(elements, list) or not 0 <= index < len(elements):
                raise BrowserDomError(f"browser target browser-{index} is absent from live DOM")
            target = elements[index]
            if action.kind is ActionKind.CLICK:
                kind = "click"
            elif action.kind is ActionKind.TYPE and target.get("role") in _FILLABLE_ROLES:
                kind = "fill"
            else:
                role = target.get("role")
                raise BrowserDomError(
                    f"unsupported browser action {action.kind.value!r} for {role!r}"
                )
            script = (
                _ACT_SCRIPT.replace(
                    "__TARGET__", json.dumps({"role": target["role"], "name": target["name"]})
                )
                .replace("__TEXT__", json.dumps(action.text if kind == "fill" else ""))
                .replace("__KIND__", json.dumps(kind))
                .replace("__LOCATE__", LOCATOR_JS)
            )
            try:
                result = cdp.evaluate(script)
            except Exception as exc:
                raise BrowserDomError(
                    f"browser {kind} outcome unverified", unverified=True
                ) from exc
            if not isinstance(result, dict) or result.get("ok") is not True:
                if kind == "fill":
                    raise BrowserDomError("browser fill read-back unverified", unverified=True)
                raise BrowserDomError("browser click target changed before dispatch")
            if kind == "click":
                return f"browser-cdp clicked {target['role']}"
            return f"browser-cdp filled {target['role']} ({len(action.text or '')} chars)"
        finally:
            cdp.close()
