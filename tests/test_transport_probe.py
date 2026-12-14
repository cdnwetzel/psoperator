"""A9 TransportProbe: fail-closed preflight, canonical origin guard, challenge halt."""

from __future__ import annotations

import pytest

from psoperator.runtime.transport_probe import (
    OriginGuard,
    ProbeInvalidated,
    ProbeRefused,
    TransportProbe,
    canonical_origin,
    check_launch,
    load_probe,
)

NOW = 1_800_000_000.0


def _probe(**kw) -> TransportProbe:
    base = {
        "version": 1,
        "origin": "https://portal.example",
        "verdict": "headed-ok",
        "probed_at": NOW - 3600,
        "ttl_days": 7.0,
        "probe_evidence_sha256": "c" * 64,
        "allowed_origins": ["https://cdn.example:8443"],
    }
    return TransportProbe(**{**base, **kw})


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://EXAMPLE.com:443/", "https://example.com"),
        ("http://example.com:80", "http://example.com"),
        ("https://example.com:8443", "https://example.com:8443"),
        ("https://[::1]:9443", "https://[::1]:9443"),
        ("https://xn--bcher-kva.example", "https://xn--bcher-kva.example"),
        ("https://127.0.0.1:8080", "https://127.0.0.1:8080"),
    ],
)
def test_canonical_origin_normalizes(raw, expected):
    assert canonical_origin(raw) == expected


@pytest.mark.parametrize(
    "bad",
    [
        "https://portal.example@evil.example/",
        "https://user:pw@portal.example",
        "https://portal.example/path",
        "https://portal.example?x=1",
        "https://portal.example#frag",
        "https://portal.example?",
        "https://portal.example#",
        "javascript:alert(1)",
        "file:///C:/Windows/win.ini",
        "chrome://settings",
        "https://portal.example:99999",
        "https://portal.example:0",
        "https://",
        "portal.example",
        "https://por tal.example",
        "https://sub.example.com.",
        "https://...",
        "https://.",
        "https://bücher.example",
        "https://straße.example",
        "https://portal\u200d.example",
        "https://portal.example\u3002",
        "https://portal.example\x00",
        "https://portal.example%2fevil.example",
        "https://evil.example\\portal.example",
    ],
)
def test_canonical_origin_rejects_confusion_and_non_web(bad):
    with pytest.raises(ValueError):
        canonical_origin(bad)


@pytest.mark.parametrize(
    "patch",
    [
        {"verdict": "maybe-ok"},
        {"probe_evidence_sha256": "C" * 64},
        {"ttl_days": 0},
        {"ttl_days": 91},
        {"probed_at": float("nan")},
        {"origin": "https://portal.example/"},
        {"allowed_origins": ["https://cdn.example/path"]},
        {"extra_key": 1},
        {"version": 2},
    ],
)
def test_load_probe_refuses_malformed_records(patch):
    raw = _probe().model_dump(mode="json")
    raw.update(patch)
    with pytest.raises(ProbeRefused):
        load_probe(raw)
    with pytest.raises(ProbeRefused):
        load_probe("{not json")
    with pytest.raises(ProbeRefused):
        load_probe({"missing": "fields"})


def test_probe_sha256_is_canonical_and_verdict_bound():
    a = _probe()
    b = load_probe(dict(reversed(list(a.model_dump(mode="json").items()))))
    assert a.sha256() == b.sha256() and len(a.sha256()) == 64
    assert _probe(verdict="assisted-only").sha256() != a.sha256()


def test_headless_ok_allows_both_modes():
    probe = _probe(verdict="headless-ok")
    assert check_launch(probe, url="https://portal.example/", headless=True, now=NOW) is probe
    assert check_launch(probe, url="https://portal.example", headless=False, now=NOW) is probe


def test_headed_ok_allows_headed_and_refuses_headless():
    probe = _probe(verdict="headed-ok")
    assert check_launch(probe, url="https://portal.example/", headless=False, now=NOW) is probe
    with pytest.raises(ProbeRefused):
        check_launch(probe, url="https://portal.example", headless=True, now=NOW)


@pytest.mark.parametrize(
    ("probe", "url", "headless", "now"),
    [
        (_probe(verdict="assisted-only"), "https://portal.example", False, NOW),
        (_probe(verdict="api-exists"), "https://portal.example", False, NOW),
        (_probe(), "https://other.example", False, NOW),
        (_probe(ttl_days=0.01), "https://portal.example", False, NOW),
        (_probe(), "https://portal.example", False, NOW - 7200),
        (_probe(), "https://portal.example", False, float("nan")),
        (_probe(), "https://portal.example", None, NOW),
    ],
)
def test_check_launch_fails_closed(probe, url, headless, now):
    with pytest.raises(ProbeRefused):
        check_launch(probe, url=url, headless=headless, now=now)


def test_origin_guard_latches_invalidation_and_rejects_naive_except_probe_refused():
    reasons = []
    guard = OriginGuard(_probe(), on_invalidate=reasons.append)
    assert guard.check("https://portal.example/case/1") == "https://portal.example"
    assert (
        guard.check("https://cdn.example:8443/frame", kind="iframe") == "https://cdn.example:8443"
    )
    with pytest.raises(ProbeInvalidated) as pre:
        guard.check("https://evil.example", kind="redirect", mutated=False)
    assert pre.value.exit_code == 2 and not isinstance(pre.value, ProbeRefused)
    # Latched: subsequent valid navigations are still refused, callback fired once.
    with pytest.raises(ProbeInvalidated) as post:
        guard.check("https://portal.example/next", mutated=True)
    assert post.value.mutated is True and post.value.exit_code == 3
    assert len(reasons) == 1 and guard.invalidated is not None


def test_origin_guard_enforces_midrun_ttl_expiry():
    now = [NOW]
    guard = OriginGuard(_probe(probed_at=NOW, ttl_days=0.01), clock=lambda: now[0])
    assert guard.check("https://portal.example/") == "https://portal.example"
    now[0] += 3600
    with pytest.raises(ProbeInvalidated) as halted:
        guard.check("https://portal.example/next", mutated=True)
    assert "expired" in str(halted.value) and halted.value.exit_code == 3
    with pytest.raises(ProbeInvalidated):
        guard.inspect_response(status_code=200, mutated=True)


@pytest.mark.parametrize("bad_clock", [float("nan"), float("-inf"), True, "now"])
def test_origin_guard_halts_on_nonfinite_or_bool_clock(bad_clock):
    guard = OriginGuard(_probe(probed_at=NOW), clock=lambda: bad_clock)
    with pytest.raises(ProbeInvalidated) as halted:
        guard.check("https://portal.example/")
    assert halted.value.exit_code == 2 and "clock" in str(halted.value)


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (403, ""),
        (429, ""),
        (401, ""),
        (503, "Incapsula _abck challenge"),
        (200, "<html>Imperva Error 15: access denied</html>"),
        (200, "Please complete the reCAPTCHA"),
    ],
)
def test_bot_challenge_invalidates_probe_and_marks_mutated(status, body):
    guard = OriginGuard(_probe())
    guard.inspect_response(status_code=200, body_sample="<html>normal case jacket</html>")
    with pytest.raises(ProbeInvalidated) as pre:
        guard.inspect_response(status_code=status, body_sample=body, mutated=False)
    assert pre.value.mutated is False
    with pytest.raises(ProbeInvalidated) as post:
        guard.inspect_response(status_code=status, body_sample=body, mutated=True)
    assert post.value.mutated is True
    with pytest.raises(ProbeInvalidated):
        guard.check("https://portal.example/after-challenge")
