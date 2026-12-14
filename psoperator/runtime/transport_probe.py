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
import json
import math
import re
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StrictFloat, StrictStr, model_validator

ProbeVerdict = Literal["api-exists", "assisted-only", "headed-ok", "headless-ok"]
MAX_TTL_DAYS = 90.0
_CLOCK_SKEW_S = 60.0
_CHALLENGE_RE = re.compile(
    r"imperva|incapsula|_abck|akamai|cf-chl|cloudflare|recaptcha|hcaptcha|captcha"
    r"|bot[- ]?challenge|error\s*15",
    re.IGNORECASE,
)


class ProbeRefused(RuntimeError):
    """Preflight refusal (CLI exit 2): no automated browser may launch."""


class ProbeInvalidated(ProbeRefused):
    """Mid-run halt: ``mutated=False`` -> refused (2); ``mutated=True`` -> outcome_unknown (3)."""

    def __init__(self, message: str, *, mutated: bool = False) -> None:
        super().__init__(message)
        self.mutated = mutated


def _origin_of_url(url: str) -> str:
    if not isinstance(url, str) or not url or len(url) > 2048 or any(c.isspace() for c in url):
        raise ValueError("invalid origin URL")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme {parts.scheme!r}")
    if parts.username is not None or parts.password is not None:
        raise ValueError("userinfo is not allowed in origins")
    host = parts.hostname
    if not host:
        raise ValueError("origin requires a hostname")
    host = host.rstrip(".").encode("idna").decode("ascii").lower()
    if ":" in host:
        host = f"[{host}]"
    port = parts.port
    default = 80 if parts.scheme == "http" else 443
    return (
        f"{parts.scheme}://{host}" if port in (None, default) else f"{parts.scheme}://{host}:{port}"
    )


def canonical_origin(url: str) -> str:
    """Return ``scheme://host[:port]`` for a bare origin, refusing paths/queries/userinfo."""
    parts = urlsplit(url)
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("origin must not contain a path, query, or fragment")
    return _origin_of_url(url)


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
    if clock > probe.probed_at + probe.ttl_days * 86_400:
        raise ProbeRefused(f"transport probe for {probe.origin} expired")
    if clock < probe.probed_at - _CLOCK_SKEW_S:
        raise ProbeRefused("transport probe is future-dated beyond clock skew")
    try:
        target = _origin_of_url(url)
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
    return probe


class OriginGuard:
    """Runtime origin allowlist + bot-challenge tripwire for an admitted probe."""

    def __init__(self, probe: TransportProbe) -> None:
        self._origins = frozenset((probe.origin, *probe.allowed_origins))

    def check(self, url: str, *, kind: str = "navigation", mutated: bool = False) -> str:
        try:
            origin = _origin_of_url(url)
        except ValueError as exc:
            raise ProbeInvalidated(f"unparseable {kind} URL", mutated=mutated) from exc
        if origin not in self._origins:
            raise ProbeInvalidated(
                f"{kind} origin {origin} outside admitted allowlist", mutated=mutated
            )
        return origin

    def inspect_response(
        self, *, status_code: int, body_sample: str = "", mutated: bool = False
    ) -> None:
        """Invalidate the run on 401/403/429 or a bot-challenge body marker."""
        challenge = bool(_CHALLENGE_RE.search(body_sample[:65_536]))
        if status_code in (401, 403, 429) or challenge:
            raise ProbeInvalidated(
                f"bot challenge / access denied (HTTP {status_code}, challenge={challenge})",
                mutated=mutated,
            )
