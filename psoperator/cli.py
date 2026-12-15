"""Command-line entry point for operational and service commands."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from psoperator.common.attestation import (
    AttestationKeyError,
    AttestationKeyring,
    SnapshotSigner,
    load_attestation_key,
    provision_attestation_key,
)
from psoperator.common.auth import load_or_create_secret
from psoperator.config import PSOperatorConfig, load_config
from psoperator.gatekeeper import killswitch
from psoperator.gatekeeper.approval import CLIApproval
from psoperator.gatekeeper.attestation_gate import AttestationGate, GateStateError
from psoperator.gatekeeper.audit import verify
from psoperator.gatekeeper.gatekeeper import Gatekeeper
from psoperator.gatekeeper.remote_executor import RemoteExecutor
from psoperator.perception.browser_dom import BrowserDomSnapshotBuilder
from psoperator.perception.snapshot import SnapshotBuilder
from psoperator.perception.webview_snapshot import WebView2SnapshotBuilder
from psoperator.runtime.freshness import FreshnessTracker
from psoperator.runtime.postconditions import MAX_POSTCONDITIONS, Postcondition
from psoperator.services.executor import build_executor
from psoperator.services.executor import serve as serve_executor
from psoperator.services.gatekeeper import serve as serve_gatekeeper
from psoperator.services.observer import build_capture as build_observer_capture
from psoperator.services.observer import serve as serve_observer
from psoperator.services.observer_client import ObserverClient, ObserverUnavailable


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="psoperator",
        description="Local, policy-gated desktop operator",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("kill", help="engage the global action kill switch")
    commands.add_parser("resume", help="explicitly disengage the kill switch")
    commands.add_parser(
        "kill-drill",
        help="engage the kill switch against a canary and verify it pre-empts (audited)",
    )

    audit = commands.add_parser("audit-verify", help="verify the audit hash chain")
    audit.add_argument("path", nargs="?", type=Path)

    executor = commands.add_parser("executor", help="run the authenticated executor service")
    executor.add_argument(
        "--backend", choices=("dryrun", "pynput", "ch9329", "webview-uia", "browser-cdp")
    )
    executor.add_argument("--browser-cdp-port", type=int, default=None)
    executor.add_argument("--browser-allowed-origin", action="append", default=[])
    executor.add_argument(
        "--focus-hwnd",
        type=int,
        default=None,
        help="intended top-level window for R-301 focus checks",
    )
    executor.add_argument(
        "--allow-unverified-focus",
        action="store_true",
        help="explicitly allow real input without an R-301 focus guard (dev only)",
    )

    observer = commands.add_parser("observer", help="run independent capture and perception")
    observer.add_argument("--backend", choices=("mss", "uvc"))
    commands.add_parser("observer-health", help="query observer lifecycle health")
    keygen = commands.add_parser(
        "attestation-keygen",
        help="provision a new owner-only observer attestation key",
    )
    keygen.add_argument("--key-id", required=True)
    keygen.add_argument("--path", type=Path)

    gatekeeper = commands.add_parser("gatekeeper", help="run the policy gatekeeper service")
    gatekeeper.add_argument("--browser-cdp-port", type=int, default=None)

    run = commands.add_parser(
        "run",
        help="run a multi-step task through the observer -> planner -> gatekeeper services (R-306)",
    )
    run.add_argument("goal", help="task goal for the element planner")
    run.add_argument("--max-steps", type=int, default=12)
    run.add_argument(
        "--llm",
        action="store_true",
        help="use the configured local element planner instead of the deterministic rule planner",
    )
    run.add_argument("--json", action="store_true", help="emit a JSON run summary")
    run.add_argument(
        "--postcondition",
        action="append",
        default=[],
        metavar="KIND[:VALUE]",
        help="verified success check (repeatable): text/element present/absent, frame_changed",
    )
    run.add_argument(
        "--postconditions-file", type=Path, help="JSON list of {kind, value} postconditions"
    )

    step = commands.add_parser(
        "journey-step",
        help="perform one observe or gatekeeper-admitted action for a dx journey",
    )
    step.add_argument(
        "--request",
        required=True,
        help='JSON request: {"op":"observe"} or {"op":"act","action":{...}} (or "-" for stdin)',
    )
    step.add_argument(
        "--webview-window-class", help="drive a WebView2 window class via WebView2Uia"
    )
    step.add_argument("--webview-hwnd", type=int, help="pin an explicit WebView2 HWND")
    step.add_argument("--browser-cdp-port", type=int, help="drive a loopback browser CDP target")

    vlm = commands.add_parser(
        "vlm-check",
        help="run the checkpoint-only advisory vision judge on a screenshot (via psrouter)",
    )
    vlm.add_argument("--image", type=Path, required=True, help="PNG/JPEG screenshot to assess")
    vlm.add_argument("--goal", default="the application screen shown", help="task goal")
    vlm.add_argument("--json", action="store_true", help="emit a JSON verdict receipt")
    return parser


def _run_vlm_check(config: PSOperatorConfig, image_path: Path, goal: str, as_json: bool) -> int:
    """Checkpoint-only advisory VLM check; never gates merges or drives input."""
    import base64
    import io
    import time

    from PIL import Image, UnidentifiedImageError

    from psoperator.harness.adapters import OllamaVisionJudge

    try:
        with Image.open(image_path) as img:
            buf = io.BytesIO()
            img.convert("RGB").save(buf, format="PNG")
        image_b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    except (
        OSError,
        ValueError,
        SyntaxError,
        Image.DecompressionBombError,
        UnidentifiedImageError,
    ) as exc:
        print(f"invalid image {image_path}: {exc}", file=sys.stderr)
        return 2

    judge = OllamaVisionJudge.from_config(config)
    start = time.monotonic()
    reply = judge._ask(judge.PROMPT.format(goal=goal), image_b64)
    elapsed_ms = round((time.monotonic() - start) * 1000)
    verdict_line = next(
        (
            ln.strip().lower()
            for ln in (reply or "").splitlines()
            if ln.strip().lower().startswith("verdict:")
        ),
        "",
    )
    recognized = verdict_line in (
        "verdict: ok",
        "verdict: problem",
        "verdict: fail",
    ) or verdict_line.startswith(("verdict: ok ", "verdict: problem", "verdict: fail"))
    if reply is None or not recognized:
        result = {
            "ok": None,
            "abstained": True,
            "verdict": "ABSTAIN",
            "findings": [],
            "reason": "endpoint unreachable/refused" if reply is None else "unparseable verdict",
            "endpoint": judge._policy.endpoint,
            "model": judge._policy.model,
            "latency_ms": elapsed_ms,
        }
        code = 3
    else:
        parsed = judge._parse(reply)
        result = {
            "ok": parsed.acceptable,
            "abstained": False,
            "verdict": "OK" if parsed.acceptable else "PROBLEM",
            "findings": list(parsed.findings),
            "endpoint": judge._policy.endpoint,
            "model": judge._policy.model,
            "latency_ms": elapsed_ms,
        }
        code = 0 if parsed.acceptable else 1
    if as_json:
        print(json.dumps(result, sort_keys=True))
    else:
        findings = ", ".join(result["findings"]) or result.get("reason") or "none"
        print(
            f"VLM {result['verdict']} ({result['model']} via {result['endpoint']}, "
            f"{elapsed_ms} ms): {findings}"
        )
    if code == 3 and not as_json:
        print(f"vlm-check abstained: {result['reason']}", file=sys.stderr)
    return code


def _kill_switch_path(config: PSOperatorConfig) -> Path | None:
    """The configured stop path, only if it is absolute.

    The gatekeeper service and an operator's shell run in different working
    directories, so a relative path names a different file in each: ``kill``
    would engage a stop the service never reads, and ``kill-drill`` would pass
    against that same wrong file. ``~`` is not expanded either, because the
    service and the operator usually run as different accounts.
    """
    path = config.kill_switch_path
    if path.is_absolute():
        return path
    print(
        f"kill switch path {str(path)!r} is relative, so this process and the "
        "gatekeeper service may read different files. Set PSOPERATOR_KILL_SWITCH_PATH "
        "to one absolute path, the same in the gatekeeper unit and the operator's "
        "environment.",
        file=sys.stderr,
    )
    return None


def _run_executor(
    config: PSOperatorConfig,
    backend: str | None,
    focus_hwnd: int | None = None,
    allow_unverified_focus: bool = False,
    browser_cdp_port: int | None = None,
    browser_allowed_origins: list[str] | None = None,
) -> int:
    selected = backend or config.executor_backend
    focus_guard = None
    if selected == "browser-cdp":
        if focus_hwnd is not None:
            print("--focus-hwnd does not apply to loopback CDP browser targets", file=sys.stderr)
            return 2
        if browser_cdp_port is None or not 1 <= browser_cdp_port <= 65535:
            print("browser-cdp requires --browser-cdp-port in 1..65535", file=sys.stderr)
            return 2
    elif selected != "dryrun":
        if selected == "ch9329" and focus_hwnd is not None:
            print(
                "--focus-hwnd checks local Win32 state and cannot verify an out-of-band "
                "ch9329 target; verify target focus via UVC/target-side evidence",
                file=sys.stderr,
            )
            return 2
        if focus_hwnd is not None:
            if focus_hwnd <= 0:
                print("--focus-hwnd must be a positive integer", file=sys.stderr)
                return 2
            from psoperator.perception.focus import FocusGuard, Win32FocusProbe

            focus_guard = FocusGuard(Win32FocusProbe(), default_hwnd=focus_hwnd)
        elif selected == "webview-uia":
            print("webview-uia requires --focus-hwnd", file=sys.stderr)
            return 2
        elif not allow_unverified_focus:
            print(
                "real input requires --focus-hwnd for R-301 focus verification "
                "(or pass --allow-unverified-focus explicitly for dev)",
                file=sys.stderr,
            )
            return 2
    secret = load_or_create_secret(config.ipc_secret_path)
    executor = build_executor(
        selected,
        port=config.ch9329_port,
        baudrate=config.ch9329_baudrate,
        browser_cdp_port=browser_cdp_port,
        browser_allowed_origins=browser_allowed_origins or (),
    )
    print(f"executor listening on {config.executor_host}:{config.executor_port} ({executor.name})")
    serve_executor(
        config.executor_host,
        config.executor_port,
        executor,
        secret,
        focus_guard,
        allow_unverified_focus,
    )
    return 0


def _run_gatekeeper(config: PSOperatorConfig, browser_port: int | None = None) -> int:
    if browser_port is not None and not 1 <= browser_port <= 65535:
        print("--browser-cdp-port must be in 1..65535", file=sys.stderr)
        return 2
    kill_switch_path = _kill_switch_path(config)
    if kill_switch_path is None:
        return 1
    secret = load_or_create_secret(config.ipc_secret_path)
    freshness = FreshnessTracker()
    executor = RemoteExecutor(config.executor_host, config.executor_port, secret)
    post_observer_client = ObserverClient(
        config.observer_host, config.observer_port, timeout=config.observer_timeout_s
    )

    def _after_snap():
        # R-203: post-action evidence is authenticated and watermarked too.
        envelope = post_observer_client.observe()
        gate.admit(envelope)
        return envelope.snapshot

    def _after_webview_snap(window_class: str, hwnd: int | None):
        envelope = post_observer_client.observe(
            webview_window_class=window_class, webview_hwnd=hwnd
        )
        gate.admit(envelope)
        return envelope.snapshot

    def _after_browser_snap(port: int):
        envelope = post_observer_client.observe(browser_cdp_port=port)
        gate.admit(envelope)
        return envelope.snapshot

    gatekeeper = Gatekeeper(config, freshness, CLIApproval(), executor, post_observer=_after_snap)

    # R-203: the service authenticates observer envelopes, so it cannot start
    # without the observer's attestation key. Fail closed rather than serve an
    # untrusted planner with no way to verify what it sends.
    key_path = config.observer_attestation_key_path
    if key_path is None:
        print(
            "gatekeeper service requires observer_attestation_key_path to authenticate "
            "observer envelopes (R-203); refusing to start without it.",
            file=sys.stderr,
        )
        return 1
    keyring = AttestationKeyring([load_attestation_key(key_path)])
    # Pin the epoch out of band when configured (closes the restart-race); else
    # trust-on-first-use (dev only). The frame watermark is persisted for the same
    # reason: in memory only, it disarms the stale-frame check on every restart.
    try:
        gate = AttestationGate(
            keyring,
            expected_epoch=config.observer_epoch,
            record=gatekeeper.record_envelope_event,
            state_path=config.gate_state_path,
        )
    except GateStateError as exc:
        print(f"gatekeeper service refusing to start: {exc}", file=sys.stderr)
        return 1

    print(f"gatekeeper listening on {config.gatekeeper_host}:{config.gatekeeper_port}")
    # Flushed: under a service manager stdout is a pipe, and the server below
    # never returns, so a buffered line might never reach the operator.
    print(f"gatekeeper watching kill switch at {kill_switch_path}", flush=True)
    serve_gatekeeper(
        config.gatekeeper_host,
        config.gatekeeper_port,
        gatekeeper,
        freshness,
        gate,
        webview_observer=_after_webview_snap,
        browser_observer=_after_browser_snap,
        browser_port=browser_port,
    )
    return 0


def _run_observer(config: PSOperatorConfig, backend: str | None) -> int:
    key_path = config.observer_attestation_key_path
    if key_path is None:
        print("observer unavailable: PSOPERATOR_OBSERVER_ATTESTATION_KEY_PATH is required")
        return 2
    try:
        key = load_attestation_key(key_path)
    except AttestationKeyError as exc:
        print(f"observer unavailable: {exc}")
        return 2
    # Sign with the configured epoch when pinned, so a gatekeeper pinned to the
    # same observer_epoch actually matches this observer (else every envelope is
    # rejected). Unset -> a fresh random epoch per lifetime (dev / TOFU).
    signer = SnapshotSigner(
        key, ttl_s=config.observer_snapshot_ttl_s, observer_epoch=config.observer_epoch
    )
    snapshots = SnapshotBuilder(max_elements=config.observer_max_elements)
    capture = build_observer_capture(config, backend)
    selected = backend or config.capture_backend
    print(
        f"observer listening on {config.observer_host}:{config.observer_port} ({selected})",
        flush=True,
    )
    serve_observer(
        config.observer_host,
        config.observer_port,
        capture,
        signer,
        snapshots,
        webview_builder=WebView2SnapshotBuilder(max_elements=config.observer_max_elements),
        browser_builder=BrowserDomSnapshotBuilder(max_elements=config.observer_max_elements),
    )
    return 0


def _run_attestation_keygen(
    config: PSOperatorConfig,
    path: Path | None,
    key_id: str,
) -> int:
    target = path or config.observer_attestation_key_path
    if target is None:
        print("attestation key path is required (--path or configuration)")
        return 2
    try:
        key = provision_attestation_key(target, key_id)
    except (AttestationKeyError, OSError) as exc:
        print(f"attestation key provisioning failed: {exc}")
        return 2
    print(f"provisioned attestation key {key.key_id!r} at {target}")
    return 0


def _run_observer_health(config: PSOperatorConfig) -> int:
    client = ObserverClient(
        config.observer_host,
        config.observer_port,
        timeout=config.observer_timeout_s,
    )
    try:
        health = client.health()
    except ObserverUnavailable as exc:
        print(exc)
        return 1
    print(
        f"{health.status.upper()}: backend={health.backend} "
        f"sequence={health.last_sequence} failures={health.consecutive_failures}"
        + (f" error={health.error}" if health.error else "")
    )
    return 0 if health.status == "ready" else 1


def _build_planner(config: PSOperatorConfig, use_llm: bool):
    from psoperator.planning.planner import LocalElementPlanner, RuleBasedPlanner

    if not use_llm:
        return RuleBasedPlanner()
    return LocalElementPlanner(
        config.model_endpoint,
        config.model_name,
        config.model_api_key,
        config.model_timeout_s,
    )


def _parse_postconditions(items: list[str], path: Path | None) -> list[Postcondition]:
    specs: list[object] = []
    if path is not None:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, list):
            raise ValueError("postconditions file must contain a JSON list")
        specs.extend(loaded)
    for item in items:
        kind, sep, value = item.partition(":")
        specs.append({"kind": kind.strip(), "value": value} if sep else {"kind": kind.strip()})
    if len(specs) > MAX_POSTCONDITIONS:
        raise ValueError(f"at most {MAX_POSTCONDITIONS} postconditions allowed")
    return [Postcondition.model_validate(spec) for spec in specs]


def _run_agent_task(
    config: PSOperatorConfig,
    goal: str,
    max_steps: int,
    use_llm: bool,
    as_json: bool,
    postconditions: list[Postcondition],
) -> int:
    from psoperator.runtime.service_loop import ServiceLoop

    observer = ObserverClient(
        config.observer_host,
        config.observer_port,
        timeout=config.observer_timeout_s,
    )
    planner = _build_planner(config, use_llm)
    try:
        loop = ServiceLoop(
            observer,
            planner,
            config.gatekeeper_host,
            config.gatekeeper_port,
            ipc_timeout_s=config.observer_timeout_s,
            postconditions=postconditions,
        )
        result = loop.run(goal, max_steps=max_steps)
    finally:
        close = getattr(planner, "close", None)
        if close is not None:
            close()

    if as_json:
        print(
            json.dumps(
                {
                    "exit_code": result.exit_code,
                    "reason": result.reason,
                    "outcome_unknown": result.outcome_unknown,
                    "steps": [
                        {
                            "step": s.step,
                            "action": s.action,
                            "target": s.target,
                            "detail": s.detail,
                            "decision": s.decision,
                            "reason": s.reason,
                            "before_frame_hash": s.before_frame_hash or None,
                            "after_frame_hash": s.after_frame_hash or None,
                            "postcondition_result": s.postcondition_result or None,
                        }
                        for s in result.steps
                    ],
                }
            )
        )
    else:
        for summary in result.steps:
            print(summary.line())
        print(f"exit={result.exit_code}: {result.reason}")
    return result.exit_code


def _run_journey_step(
    config: PSOperatorConfig,
    raw_request: str,
    *,
    webview_window_class: str | None = None,
    webview_hwnd: int | None = None,
    browser_cdp_port: int | None = None,
) -> int:
    """Single-step bridge for ``dx verify-gui --journey`` (windows_uia or loopback web_cdp)."""
    if webview_window_class is not None or webview_hwnd is not None:
        if browser_cdp_port is not None:
            print(
                json.dumps({"error": "--browser-cdp-port is mutually exclusive with --webview-*"})
            )
            return 2
        from psoperator.runtime.webview_journey import run_webview_journey_step

        raw = sys.stdin.read() if raw_request == "-" else raw_request
        return run_webview_journey_step(
            raw,
            window_class=webview_window_class
            if webview_window_class is not None
            else "Tauri Window",
            hwnd=webview_hwnd,
        )
    import base64

    from psoperator.common.ipc import IPCError
    from psoperator.runtime.actions import parse_action
    from psoperator.runtime.service_loop import (
        EXIT_FAILED,
        EXIT_OUTCOME_UNKNOWN,
        _send_and_recv,
    )

    raw = sys.stdin.read() if raw_request == "-" else raw_request
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        print(json.dumps({"error": f"invalid JSON: {exc}"}))
        return EXIT_FAILED
    if not isinstance(payload, dict):
        print(json.dumps({"error": "request must be a JSON object"}))
        return EXIT_FAILED
    op = payload.get("op")
    observer = ObserverClient(
        config.observer_host,
        config.observer_port,
        timeout=config.observer_timeout_s,
    )

    def _observe_once():
        if browser_cdp_port is not None:
            return observer.observe(browser_cdp_port=browser_cdp_port)
        return observer.observe()

    if op == "observe":
        try:
            attestation = _observe_once()
        except ObserverUnavailable as exc:
            print(json.dumps({"error": str(exc)}))
            return EXIT_FAILED
        snap = attestation.snapshot
        print(
            json.dumps(
                {
                    "state": {
                        "frame_id": snap.frame_id,
                        "elements": [
                            {"id": e.element_id, "label": e.label, "role": e.control_type}
                            for e in snap.elements
                        ],
                    },
                    "frame_png_b64": (
                        base64.b64encode(snap.png_bytes).decode("ascii")
                        if getattr(snap, "png_bytes", None)
                        else None
                    ),
                    "observer": {
                        "key_id": attestation.body.key_id,
                        "frame_hash": snap.frame_hash,
                    },
                }
            )
        )
        return 0
    if op == "act":
        try:
            action_spec = dict(payload["action"])
            expected_frame = payload.get("expected_frame_id")
            expected_hash = payload.get("expected_frame_hash")
            if (
                type(expected_frame) is not int
                or not isinstance(expected_hash, str)
                or not expected_hash
            ):
                print(json.dumps({"decision": "refused", "reason_code": "missing_frame_evidence"}))
                return EXIT_FAILED
            if (
                action_spec.get("frame_id") is not None
                and action_spec["frame_id"] != expected_frame
            ):
                print(json.dumps({"decision": "refused", "reason_code": "frame_changed"}))
                return EXIT_FAILED
            raw_conds = payload.get("postconditions")
            if raw_conds is not None and (
                not isinstance(raw_conds, list) or len(raw_conds) > MAX_POSTCONDITIONS
            ):
                raise ValueError("invalid postconditions")
            postconditions = [Postcondition.model_validate(c) for c in (raw_conds or [])]
            attestation = _observe_once()
            snap = attestation.snapshot
            stale = (
                snap.frame_id <= expected_frame
                if browser_cdp_port is not None
                else (expected_frame != snap.frame_id or expected_hash != snap.frame_hash)
            )
            if stale:
                print(json.dumps({"decision": "refused", "reason_code": "frame_changed"}))
                return EXIT_FAILED
            if "kind" in action_spec and "action" not in action_spec:
                action_spec["action"] = action_spec.pop("kind")
            action_spec["frame_id"] = snap.frame_id
            action = parse_action(json.dumps(action_spec), snap.frame_id)
            if (
                browser_cdp_port is not None
                and action.target_element_id
                and snap.find(action.target_element_id) is None
            ):
                print(json.dumps({"decision": "refused", "reason_code": "target_changed"}))
                return EXIT_FAILED
        except (ObserverUnavailable, KeyError, TypeError, ValueError) as exc:
            print(json.dumps({"decision": "refused", "reason_code": f"invalid_step:{exc}"}))
            return EXIT_FAILED
        wire = {
            "action": action.to_dict(),
            "attestation": attestation.model_dump(mode="json"),
            "context": payload.get("context") or {},
        }
        if browser_cdp_port is not None:
            wire["browser_cdp_port"] = browser_cdp_port
        if payload.get("postconditions") is not None:
            wire["postconditions"] = payload["postconditions"]
        try:
            reply = _send_and_recv(
                config.gatekeeper_host,
                config.gatekeeper_port,
                wire,
                config.observer_timeout_s,
            )
        except (OSError, IPCError) as exc:
            print(json.dumps({"decision": "outcome_unknown", "reason_code": f"reply_lost:{exc}"}))
            return EXIT_OUTCOME_UNKNOWN
        if reply.get("ok") is not True or not isinstance(reply.get("decision"), dict):
            print(
                json.dumps(
                    {
                        "decision": "refused",
                        "reason_code": str(reply.get("error") or "envelope_rejected"),
                    }
                )
            )
            return EXIT_FAILED
        kind = str(reply["decision"].get("kind") or "")
        if (
            postconditions
            and kind in ("executed", "dry-run")
            and reply["decision"].get("postcondition_result") != "passed"
        ):
            # Input already ran against a gatekeeper that did not verify our checks.
            kind = "postcondition-unverified"
        approved = kind in ("executed", "dry-run")
        decision = (
            "approved"
            if approved
            else "outcome_unknown"
            if kind == "postcondition-unverified"
            else "refused"
        )
        print(
            json.dumps(
                {
                    "decision": decision,
                    "reason_code": kind or "unknown",
                    "detail": reply["decision"].get("reason"),
                    "before_frame_hash": reply["decision"].get("before_frame_hash"),
                    "after_frame_hash": reply["decision"].get("after_frame_hash"),
                    "postcondition_result": reply["decision"].get("postcondition_result"),
                    "audit_seq": reply["decision"].get("audit_seq"),
                    "audit_hash": reply["decision"].get("audit_hash"),
                }
            )
        )
        if decision == "outcome_unknown":
            return EXIT_OUTCOME_UNKNOWN
        return 0 if approved else EXIT_FAILED
    print(json.dumps({"error": f"unsupported op {op!r}"}))
    return EXIT_FAILED


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    config = load_config()

    if args.command in ("kill", "resume", "kill-drill"):
        kill_switch_path = _kill_switch_path(config)
        if kill_switch_path is None:
            return 2
    if args.command == "kill":
        killswitch.engage(kill_switch_path)
        print(f"kill switch engaged: {kill_switch_path}")
        return 0
    if args.command == "resume":
        killswitch.disengage(kill_switch_path)
        print(f"kill switch disengaged: {kill_switch_path}")
        return 0
    if args.command == "kill-drill":
        from PIL import Image

        from psoperator.gatekeeper.drills import DrillFailed, kill_switch_drill
        from psoperator.gatekeeper.executor import DryRunExecutor
        from psoperator.perception.capture import Frame
        from psoperator.runtime.actions import Action, ActionKind
        from psoperator.runtime.freshness import FreshnessTracker

        gatekeeper = Gatekeeper(config, FreshnessTracker(), CLIApproval(), DryRunExecutor())
        canary = Action(ActionKind.WAIT, 1, seconds=0.0)
        frame = Frame.from_image(1, Image.new("RGB", (8, 8), "black"))
        try:
            result = kill_switch_drill(gatekeeper, kill_switch_path, action=canary, frame=frame)
        except DrillFailed as exc:
            print(f"KILL-SWITCH DRILL FAILED: {exc}", file=sys.stderr)
            return 1
        print(
            f"kill-switch drill passed: canary pre-empted -> {result.decision_kind} "
            f"at {kill_switch_path}; receipt appended to {config.audit_log_path}"
        )
        return 0
    if args.command == "audit-verify":
        result = verify(args.path or config.audit_log_path)
        print(
            f"{'OK' if result.ok else 'FAILED'}: {result.lines_checked} records checked"
            + (f" ({result.error})" if result.error else "")
        )
        return 0 if result.ok else 1
    if args.command == "executor":
        return _run_executor(
            config,
            args.backend,
            args.focus_hwnd,
            args.allow_unverified_focus,
            args.browser_cdp_port,
            args.browser_allowed_origin,
        )
    if args.command == "observer":
        return _run_observer(config, args.backend)
    if args.command == "observer-health":
        return _run_observer_health(config)
    if args.command == "attestation-keygen":
        return _run_attestation_keygen(config, args.path, args.key_id)
    if args.command == "gatekeeper":
        return _run_gatekeeper(config, args.browser_cdp_port)
    if args.command == "run":
        if args.max_steps < 1:
            print("--max-steps must be >= 1", file=sys.stderr)
            return 2
        try:
            postconditions = _parse_postconditions(args.postcondition, args.postconditions_file)
        except (OSError, ValueError) as exc:
            print(f"invalid postconditions: {exc}", file=sys.stderr)
            return 2
        return _run_agent_task(
            config, args.goal, args.max_steps, args.llm, args.json, postconditions
        )
    if args.command == "vlm-check":
        return _run_vlm_check(config, args.image, args.goal, args.json)
    if args.command == "journey-step":
        return _run_journey_step(
            config,
            args.request,
            webview_window_class=args.webview_window_class,
            webview_hwnd=args.webview_hwnd,
            browser_cdp_port=args.browser_cdp_port,
        )
    raise AssertionError(f"unhandled command {args.command}")
