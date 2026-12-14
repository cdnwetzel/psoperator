"""A9 per-site transport-decision probe: fail-closed preflight and origin guard.

A browser automation lane must hold a current, human-admitted
:class:`TransportProbe` before launching against an origin. Missing, malformed,
expired, or mode-mismatched probes refuse launch (exit 2). Redirects, popups,
iframes, or bot challenges (403 / CAPTCHA / Imperva) invalidate the probe
mid-run: callers raise :class:`ProbeInvalidated` before any mutation (refused)
or with ``mutated=True`` after one (``outcome_unknown``, exit 3).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StrictFloat, StrictStr, model_validator

ProbeVerdict = Literal["api-exists", "assisted-only", "headed-ok", "headless-ok"]
MAX_TTL_DAYS = 90.0
_CLOCK_SKEW_S = 60.0
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_CHALLENGE_RE = re.compile(
    r"imperva|incapsula|_abck|akamai|cf-chl|cloudflare|recaptcha|hcaptcha|captcha"
    r"|bot[- ]?challenge|error\s*15",
    re.IGNORECASE,
)


class ProbeRefused(RuntimeError):
    """Preflight refusal (CLI exit 2): no automated browser may launch."""

    exit_code = 2


class ProbeInvalidated(RuntimeError):
    """Mid-run halt: ``mutated=False`` -> refused (2); ``mutated=True`` -> outcome_unknown (3)."""

    def __init__(self, message: str, *, mutated: bool = False) -> None:
        super().__init__(message)
        self.mutated = mutated
        self.exit_code = 3 if mutated else 2


def _valid_host(host: str) -> str:
    """Validate an ASCII DNS name or IP literal without IDNA-2003 collapsing."""
    if not host or len(host) > 253 or host.endswith("."):
        raise ValueError("empty or trailing-dot hostname is not allowed")
    try:
        ip = ipaddress.ip_address(host)
        return f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
    except ValueError:
        pass
    if any(not _LABEL_RE.fullmatch(label) for label in host.split(".")):
        raise ValueError(f"invalid ASCII DNS hostname {host!r}")
    return host


def origin_of_url(url: str) -> str:
    """Return ``scheme://host[:port]`` for a full URL, permitting paths/queries.

    Userinfo, non-ASCII hosts, backslashes, and control characters are refused.
    """
    # Reject non-ASCII (including U+3002 / ZWJ / IDNA-2003 folds), backslashes,
    # whitespace, and C0/DEL controls that WHATWG and urllib parse differently.
    if (
        not isinstance(url, str)
        or not 1 <= len(url) <= 2048
        or any(ord(c) < 0x21 or ord(c) > 0x7E for c in url)
        or "\\" in url
    ):
        raise ValueError("invalid or non-ASCII origin URL")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme {parts.scheme!r}")
    if parts.username is not None or parts.password is not None:
        raise ValueError("userinfo is not allowed in origins")
    host = parts.hostname
    if not host or "%" in host:
        raise ValueError("invalid or percent-encoded hostname")
    host = _valid_host(host.lower())
    port = parts.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    default = 80 if parts.scheme == "http" else 443
    return (
        f"{parts.scheme}://{host}" if port in (None, default) else f"{parts.scheme}://{host}:{port}"
    )


def canonical_origin(url: str) -> str:
    """Return ``scheme://host[:port]`` for a bare origin, refusing paths/queries/userinfo."""
    if not isinstance(url, str):
        raise ValueError("origin must be a string")
    parts = urlsplit(url)
    if parts.path not in ("", "/") or "?" in url or "#" in url:
        raise ValueError("origin must not contain a path, query, or fragment")
    return origin_of_url(url)


class TransportProbe(BaseModel):
    """Versioned, hash-bindable per-site transport decision (A9)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1] = 1
    origin: StrictStr = Field(min_length=1, max_length=256)
    verdict: ProbeVerdict
    probed_at: StrictFloat = Field(ge=0)
    ttl_days: StrictFloat = Field(gt=0, le=MAX_TTL_DAYS)
    probe_evidence_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    allowed_origins: tuple[StrictStr, ...] = Field(default=(), max_length=16)

    @model_validator(mode="after")
    def _canonical_origins(self) -> "TransportProbe":
        if not math.isfinite(self.probed_at) or not math.isfinite(self.ttl_days):
            raise ValueError("probe timestamps must be finite")
        if canonical_origin(self.origin) != self.origin:
            raise ValueError(f"origin {self.origin!r} is not canonical")
        for extra in self.allowed_origins:
            if canonical_origin(extra) != extra:
                raise ValueError(f"allowed origin {extra!r} is not canonical")
        return self

    def sha256(self) -> str:
        """Canonical SHA-256 bound into the human GATE admission and ledger EVIDENCE."""
        blob = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def load_probe(source: str | Path | Mapping[str, object]) -> TransportProbe:
    """Load and validate a probe record, failing closed with ``ProbeRefused``."""
    try:
        if isinstance(source, Path):
            data = json.loads(source.read_text(encoding="utf-8"))
        elif isinstance(source, str):
            data = json.loads(source)
        elif isinstance(source, Mapping):
            data = dict(source)
        else:
            raise TypeError("probe source must be JSON text, a Path, or a mapping")
        return TransportProbe.model_validate(data)
    except Exception as exc:
        raise ProbeRefused(
            f"invalid or missing transport probe: {type(exc).__name__}: {exc}"
        ) from exc


def check_launch(
    probe: TransportProbe, *, url: str, headless: bool, now: float | None = None
) -> TransportProbe:
    """Verify freshness, target origin, and verdict mode before browser launch."""
    clock = time.time() if now is None else now
    if isinstance(clock, bool) or not isinstance(clock, (int, float)) or not math.isfinite(clock):
        raise ProbeRefused("invalid clock")
    if type(headless) is not bool:
        raise ProbeRefused("headless must be a boolean")
    if clock > probe.probed_at + probe.ttl_days * 86_400:
        raise ProbeRefused(f"transport probe for {probe.origin} expired")
    if clock < probe.probed_at - _CLOCK_SKEW_S:
        raise ProbeRefused("transport probe is future-dated beyond clock skew")
    try:
        target = origin_of_url(url)
    except ValueError as exc:
        raise ProbeRefused(str(exc)) from exc
    if target != probe.origin:
        raise ProbeRefused(f"launch origin {target} does not match probe origin {probe.origin}")
    if probe.verdict == "assisted-only":
        raise ProbeRefused("verdict assisted-only forbids automated CDP/Playwright launch")
    if probe.verdict == "api-exists":
        raise ProbeRefused(
            "verdict api-exists requires the scoped API/MCP lane, not browser automation"
        )
    if probe.verdict == "headed-ok" and headless:
        raise ProbeRefused("verdict headed-ok refuses --headless launch")
    if probe.verdict not in ("headed-ok", "headless-ok"):
        raise ProbeRefused(f"unsupported verdict {probe.verdict!r}")
    return probe


class OriginGuard:
    """Latching origin allowlist, TTL, and bot-challenge tripwire for a probe."""

    def __init__(
        self,
        probe: TransportProbe,
        *,
        clock: Callable[[], float] = time.time,
        on_invalidate: Callable[[str], None] | None = None,
    ) -> None:
        self._origins = frozenset((probe.origin, *probe.allowed_origins))
        self._expires_at = probe.probed_at + probe.ttl_days * 86_400
        self._clock = clock
        self._on_invalidate = on_invalidate
        self._invalidated: str | None = None

    @property
    def invalidated(self) -> str | None:
        return self._invalidated

    def _halt(self, reason: str, mutated: bool) -> None:
        if self._invalidated is None:
            self._invalidated = reason
            if self._on_invalidate is not None:
                self._on_invalidate(reason)
        raise ProbeInvalidated(self._invalidated, mutated=mutated)

    def _check_fresh(self, mutated: bool) -> None:
        now = self._clock()
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            self._halt("invalid clock during run", mutated)
        if now > self._expires_at:
            self._halt("transport probe expired mid-run", mutated)

    def check(self, url: str, *, kind: str = "navigation", mutated: bool = False) -> str:
        if self._invalidated is not None:
            raise ProbeInvalidated(self._invalidated, mutated=mutated)
        self._check_fresh(mutated)
        try:
            origin = origin_of_url(url)
        except ValueError as exc:
            self._halt(f"unparseable {kind} URL", mutated)
            raise exc  # unreachable: _halt always raises
        if origin not in self._origins:
            self._halt(f"{kind} origin {origin} outside admitted allowlist", mutated)
        return origin

    def inspect_response(
        self, *, status_code: int, body_sample: str = "", mutated: bool = False
    ) -> None:
        """Invalidate the run on 401/403/429 or a bot-challenge body marker."""
        if self._invalidated is not None:
            raise ProbeInvalidated(self._invalidated, mutated=mutated)
        self._check_fresh(mutated)
        challenge = bool(_CHALLENGE_RE.search(body_sample[:65_536]))
        if status_code in (401, 403, 429) or challenge:
            self._halt(
                f"bot challenge / access denied (HTTP {status_code}, challenge={challenge})",
                mutated,
            )
