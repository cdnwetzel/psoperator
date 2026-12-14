"""Signed browser-DOM snapshot builder for ObserverService (Rank 11, docs/32 §5.3).

Enumerates interactive elements by ARIA role + accessible name over loopback
CDP; text-input/editable values are never read, duplicate ``(role, name)``
pairs fail closed, and an optional A9 ``OriginGuard`` checks the target URL
before any page-world script runs and again after extraction.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any, Protocol

from psoperator.common.schema import (
    MAX_CONTROL_TYPE_CHARS,
    MAX_SNAPSHOT_ELEMENTS,
    PerceptionSnapshot,
    UIElementRef,
)
from psoperator.perception.browser_cdp import LoopbackCdp
from psoperator.perception.capture import Frame
from psoperator.runtime.transport_probe import OriginGuard

MAX_BROWSER_NAME_CHARS = 96
MAX_BROWSER_LABEL_CHARS = 128
ALLOWED_ROLES = frozenset(
    {"button", "link", "textbox", "combobox", "checkbox", "radio", "tab", "menuitem"}
)

DOM_SELECTOR_JS = (
    "button, a[href], input, textarea, select, "
    '[role="button"], [role="link"], [role="textbox"], [role="combobox"], '
    '[role="checkbox"], [role="radio"], [role="tab"], [role="menuitem"]'
)

LOCATOR_JS = """
  const tagOf = el => (el.tagName || '').toUpperCase();
  const typeOf = el => tagOf(el) === 'INPUT'
    ? (el.getAttribute('type') || 'text').toLowerCase() : '';
  const norm = s => (s || '').replace(/\\s+/g, ' ').trim();
  const roleOf = el => {
    const explicit = (el.getAttribute('role') || '').trim().toLowerCase().split(/\\s+/)[0];
    if (explicit) return explicit;
    const byTag = {BUTTON: 'button', A: 'link', SELECT: 'combobox', TEXTAREA: 'textbox'};
    if (byTag[tagOf(el)]) return byTag[tagOf(el)];
    if (tagOf(el) !== 'INPUT') return 'unknown';
    const t = typeOf(el);
    if (['checkbox', 'radio'].includes(t)) return t;
    if (['submit', 'button'].includes(t)) return 'button';
    return t === 'hidden' ? 'hidden' : 'textbox';
  };
  const nameOf = (el, role) => {
    const tag = tagOf(el);
    const isButtonInput = tag === 'INPUT' && ['submit', 'button'].includes(typeOf(el));
    const isDisplay = ['button', 'link', 'tab', 'menuitem'].includes(role)
      && !['INPUT', 'TEXTAREA', 'SELECT'].includes(tag) && !el.isContentEditable;
    return norm(
      el.getAttribute('aria-label') || (isDisplay ? el.innerText : '')
      || (isButtonInput ? el.value : '') || el.getAttribute('placeholder')
      || el.getAttribute('name')
    );
  };
  const labelOf = (el, role, name) => typeOf(el) === 'password'
    ? `${role}(password): ${name}` : `${role}: ${name}`;
"""

EXTRACT_DOM_SCRIPT = """
(() => {
  const sel = __SELECTOR__;
  const allowed = new Set([
    'button','link','textbox','combobox','checkbox','radio','tab','menuitem'
  ]);
__LOCATOR__
  const elements = [];
  for (const el of document.querySelectorAll(sel)) {
    const r = el.getBoundingClientRect();
    const role = roleOf(el);
    if (!allowed.has(role)) continue;
    const hidden = el.getAttribute('aria-hidden') === 'true';
    if (r.width <= 0 || r.height <= 0 || el.disabled || hidden) continue;
    elements.push({
      role, name: nameOf(el, role).slice(0, 96), input_type: typeOf(el),
      x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height)
    });
  }
  return {url: location.href, elements};
})()
""".replace("__SELECTOR__", json.dumps(DOM_SELECTOR_JS)).replace("__LOCATOR__", LOCATOR_JS)


class BrowserTransport(Protocol):
    target_url: str

    def evaluate(self, expression: str) -> Any: ...
    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]: ...
    def close(self) -> None: ...


class BrowserDomError(RuntimeError):
    """DOM observation failed closed; ``unverified=True`` means a write may have landed."""

    def __init__(self, message: str = "", *, unverified: bool = False) -> None:
        super().__init__(message)
        self.unverified = unverified


class BrowserDomSnapshotBuilder:
    def __init__(
        self,
        *,
        cdp_factory: Callable[[int], BrowserTransport] = LoopbackCdp.attach,
        max_elements: int = MAX_SNAPSHOT_ELEMENTS,
        origin_guard: OriginGuard | None = None,
    ) -> None:
        if not 1 <= max_elements <= MAX_SNAPSHOT_ELEMENTS:
            raise ValueError(f"max_elements must be in 1..{MAX_SNAPSHOT_ELEMENTS}")
        self._cdp_factory, self._max_elements, self._origin_guard = (
            cdp_factory,
            max_elements,
            origin_guard,
        )

    def build(self, frame: Frame, *, cdp_port: int) -> PerceptionSnapshot:
        cdp = self._cdp_factory(cdp_port)
        try:
            if self._origin_guard is not None:
                if not cdp.target_url:
                    raise BrowserDomError("browser target URL unavailable for origin check")
                self._origin_guard.check(cdp.target_url, kind="browser-target")
            raw = cdp.evaluate(EXTRACT_DOM_SCRIPT)
        finally:
            cdp.close()
        if not isinstance(raw, dict) or not isinstance(raw.get("elements"), list):
            raise BrowserDomError("browser DOM extraction returned an invalid payload")
        if self._origin_guard is not None:
            if not isinstance(raw.get("url"), str):
                raise BrowserDomError("browser DOM extraction omitted page URL")
            self._origin_guard.check(raw["url"], kind="browser-observation")
        elements: list[UIElementRef] = []
        seen: set[tuple[str, str]] = set()
        for item in raw["elements"]:
            role, name = (
                (item.get("role"), item.get("name")) if isinstance(item, dict) else (None, None)
            )
            rect = (
                tuple(item.get(k) for k in ("x", "y", "w", "h")) if isinstance(item, dict) else ()
            )
            valid_role = (
                isinstance(role, str)
                and role in ALLOWED_ROLES
                and len(role) <= MAX_CONTROL_TYPE_CHARS
            )
            valid_name = isinstance(name, str) and 1 <= len(name) <= MAX_BROWSER_NAME_CHARS
            valid_rect = (
                len(rect) == 4 and all(type(v) is int for v in rect) and rect[2] > 0 and rect[3] > 0
            )
            if not (valid_role and valid_name and valid_rect):
                raise BrowserDomError("browser DOM element has invalid or unnamed role/name/rect")
            key = (role, name)
            if key in seen:
                raise BrowserDomError(f"duplicate browser locator for role {role!r}")
            seen.add(key)
            is_password = item.get("input_type") == "password"
            label = f"{role}(password): {name}" if is_password else f"{role}: {name}"
            elements.append(
                UIElementRef(
                    element_id=f"browser-{len(elements)}",
                    frame_id=frame.frame_id,
                    label=label,
                    bbox=rect,
                    control_type=role,
                    source="a11y",
                )
            )
            if len(elements) > self._max_elements:
                raise BrowserDomError("browser DOM exceeds max_elements")
        return PerceptionSnapshot(
            frame_id=frame.frame_id,
            captured_at=frame.captured_at,
            frame_hash=frame.sha256,
            screen_size=frame.image.size,
            elements=tuple(elements),
        )
