"""Real seam adapters: pxx as the Coder, a shell command as the Gate.

These are the only parts of the harness that touch the outside world (a
subprocess). They are import-safe with no pxx installed and are kept thin so
the state machine and ladder remain pure and unit-tested. The harness never
imports these directly — the operator wires them in at the edge.

Model-lane routing lives here, not in tracked config: endpoints are a
data-egress surface (see WORKFLOW.md), so a ``LanePolicy`` maps a logical
``Lane`` to a model id and endpoint supplied by the operator via env/CLI.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from psoperator.harness.model import (
    CoderResult,
    GateResult,
    JudgeResult,
    Lane,
    ReviewResult,
    Task,
)

# pxx's summary tail, e.g.:
#   [net: pxx-pre/20260823T121231Z] [committed a4564158] (rounds=4 tokens=8056 diff_lines=2)
_NET = re.compile(r"\[net:\s*([^\]]+)\]")
_COMMITTED = re.compile(r"\[committed\s+([0-9a-f]+)\]")
# pxx >= 2.9.3 says why --commit committed nothing: [not committed: <reason>]
_NOT_COMMITTED = re.compile(r"\[not committed:\s*([a-z_]+)\]")
# pxx's note when a failed run's safety net was not (fully) restored.
_NOT_RESTORED = re.compile(r"\[net (?:not|partly) restored:")
_DIFF_LINES = re.compile(r"diff_lines=(\d+)")
# pxx's usage-error exit: `pxx review` with no diff to review exits 64.
_PXX_EXIT_USAGE = 64


def _is_private_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return (ip.is_loopback or ip.is_private or ip.is_link_local) and not (
        ip.is_multicast or ip.is_unspecified
    )


def parse_verdict_token(reply: str | None) -> str | None:
    """Shared exact-token VERDICT reader -> 'OK' | 'PROBLEM' | None (abstain).

    A prompt echo ('VERDICT: OK or PROBLEM'), an unknown token, or conflicting
    verdict lines abstain rather than guessing.
    """
    seen: set[str] = set()
    for line in (reply or "").splitlines():
        s = line.strip()
        if not s.lower().startswith("verdict:"):
            continue
        raw = s.split(":", 1)[1].strip().strip("*_` .\t").lower()
        if raw == "ok":
            seen.add("OK")
        elif raw in ("problem", "fail"):
            seen.add("PROBLEM")
        else:
            return None
    return next(iter(seen)) if len(seen) == 1 else None


def _is_local_or_lan_host(host: str) -> bool:
    """Loopback/RFC-1918/ULA/link-local only, verified after DNS resolution.

    Resolving also defeats decimal/hex/octal IPv4 literals (e.g. 134744072 or
    0x08080808 -> 8.8.8.8) and search-domain expansion of dotless names.
    """
    if not host or host.endswith("."):
        return False
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        return _is_private_ip(literal)
    import socket

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        try:
            resolved = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if not _is_private_ip(resolved):
            return False
    return True


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# Serialises vision captures, which briefly override the process-wide DISPLAY.
_DISPLAY_LOCK = threading.Lock()


def _verdict(stdout: str) -> str | None:
    """pxx review's verdict header: the FIRST ``verdict: X`` line of stdout
    (uppercased), or None. pxx prints it before the findings, and a finding's
    message can itself contain a ``verdict:`` line -- reading any later line
    would let review text override the verdict (Codex review)."""
    for line in (stdout or "").splitlines():
        s = line.strip()
        if s.lower().startswith("verdict:"):
            return s.split(":", 1)[1].strip().upper() or None
    return None


def _net_tag(net: str | None) -> str | None:
    """The rewind ref from a `[net: ...]` marker. `pxx-pre/<ts>+stash` names the
    tag AND says a stash was taken; only `pxx-pre/<ts>` is a usable ref."""
    return net.strip().removesuffix("+stash") if net else None


def _last(pattern: re.Pattern, text: str) -> str | None:
    """Group(1) of the LAST match, or None. pxx's summary tail is at the end of
    the output, and model prose earlier in the stream can echo a [net: …] or
    [committed …] token — first-match would let that prose spoof the coder's own
    evidence (a fake [committed …] even flips `changed` to True)."""
    matches = pattern.findall(text)
    return matches[-1] if matches else None


@dataclass(frozen=True)
class LanePolicy:
    """Maps logical lanes to (model, endpoint). Operator-supplied, never tracked.

    Example (proven on the LAN): SMALL->qwen2.5:14b, STANDARD->gpt-oss:20b,
    DEEP->a larger local model, all on an Ollama endpoint. Only the lanes an
    operator populates are usable; an unmapped lane raises rather than guess.
    """

    models: dict[Lane, str]
    endpoint: str
    provider: str = "ollama"
    #: Optional per-lane endpoint override. A single ``endpoint`` assumes every
    #: lane -- and the reviewer -- lives on one server, which forces the whole
    #: loop onto one box. That is a real constraint: the strongest local coder
    #: may sit on different hardware from the reviewer, and separation of duties
    #: WANTS them apart. Lanes absent here fall back to ``endpoint``, so existing
    #: single-endpoint configs behave exactly as before.
    endpoints: dict[Lane, str] | None = None
    #: Optional per-lane provider override, for a lane whose endpoint speaks a
    #: different API than the default provider (e.g. an OpenAI-compatible vLLM
    #: server alongside Ollama).
    providers: dict[Lane, str] | None = None

    def model_for(self, lane: Lane) -> str:
        try:
            return self.models[lane]
        except KeyError as exc:
            raise ValueError(f"no model mapped for lane {lane.value!r}") from exc

    def endpoint_for(self, lane: Lane) -> str:
        """Endpoint serving ``lane``; falls back to the shared ``endpoint``."""
        if self.endpoints:
            return self.endpoints.get(lane, self.endpoint)
        return self.endpoint

    def provider_for(self, lane: Lane) -> str:
        """Provider for ``lane``; falls back to the shared ``provider``."""
        if self.providers:
            return self.providers.get(lane, self.provider)
        return self.provider


class PxxCoder:
    """Drive ``pxx loop`` for one bounded, gated task.

    Fenced by ``--scope`` and gated by ``PXX_TEST_COMMAND=task.gate_command``;
    pxx nets the tree (rewindable tag) and commits on success. Parses the
    summary tail into a CoderResult. Requires the ``pxx`` binary on PATH; the
    class imports fine without it and only shells out in :meth:`run`.
    """

    def __init__(
        self,
        policy: LanePolicy,
        *,
        cwd: str,
        pxx_bin: str = "pxx",
        native_timeout_s: int = 540,
        run_timeout_s: float = 2400.0,
    ) -> None:
        self._policy = policy
        self._cwd = cwd
        self._pxx = pxx_bin
        self._native_timeout = native_timeout_s
        self._run_timeout = run_timeout_s

    def run(self, task: Task) -> CoderResult:
        try:
            model = self._policy.model_for(task.lane)
        except ValueError as exc:
            # An unmapped lane is an operator config gap, not a crash. Return a
            # no-change result so the escalation ladder can proceed to REVIEW
            # with an intact evidence bundle, rather than letting the ValueError
            # escape and kill an unattended SoftLoop.run.
            return CoderResult(changed=False, summary=f"no model mapped for lane: {exc}")
        env_overrides = {
            "PXX_PROVIDER": self._policy.provider_for(task.lane),
            "PXX_BASE_URL": self._policy.endpoint_for(task.lane),
            "PXX_MODEL": model,
            "PXX_TEST_COMMAND": task.gate_command,
            "PXX_NATIVE_TIMEOUT": str(self._native_timeout),
        }
        # --commit: on COMPLETED, pxx commits the session's work (undo still
        # available via the pxx-pre tag). Without it the fix lands uncommitted,
        # so an autonomous run leaves the tree dirty and the coder self-reports
        # no change even when it fixed the code — the live proof caught exactly
        # that. The gate stays authoritative either way; this makes the coder's
        # own evidence (commit sha, changed flag) accurate too.
        cmd = [
            self._pxx,
            "loop",
            "--scope",
            task.scope,
            "--commit",
            "-m",
            task.goal,
        ]
        try:
            proc = self._invoke(cmd, env_overrides)
        except subprocess.TimeoutExpired as exc:
            # A hung coder is a no-change round, not a crash; the ladder then
            # escalates or reviews. Never let an unattended run die here. But a
            # timed-out pxx run may already have created its safety tag + edits,
            # so recover the net_tag from partial output for the rewind path.
            partial = _decode(exc.output) + _decode(exc.stderr)
            net = _last(_NET, partial)
            return CoderResult(
                changed=False,
                summary=f"coder timed out after {self._run_timeout}s",
                net_tag=_net_tag(net),
            )
        except OSError as exc:
            return CoderResult(changed=False, summary=f"coder failed to launch: {exc}")
        return self._parse(proc.stdout + proc.stderr, getattr(proc, "returncode", None))

    # -- seams for tests / alternate transports ---------------------------
    def _invoke(self, cmd: list[str], env_overrides: dict[str, str]):  # pragma: no cover - I/O
        import os

        env = os.environ.copy()
        env.update(env_overrides)
        return subprocess.run(
            cmd,
            cwd=self._cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=self._run_timeout,
            check=False,
        )

    @staticmethod
    def _parse(output: str, returncode: int | None = None) -> CoderResult:
        # Anchor to the LAST occurrence of each marker so model prose earlier in
        # the output cannot spoof the coder's self-reported evidence.
        net = _last(_NET, output)
        committed = _last(_COMMITTED, output)
        skipped = _last(_NOT_COMMITTED, output)
        if committed and skipped:
            # Both appear: the later one is pxx's own tail, the other is prose.
            if output.rfind(f"[committed {committed}") > output.rfind("[not committed:"):
                skipped = None
            else:
                committed = None
        diff = _last(_DIFF_LINES, output)
        diff_lines = int(diff) if diff else 0
        summary = output.strip().splitlines()[-1] if output.strip() else ""
        kept = skipped is not None and skipped != "nothing_to_commit"
        if returncode in (None, 0):
            changed = diff_lines > 0 or committed is not None or kept
        else:
            # A failed run's edits are gone only when pxx restored its net: a
            # [net: ...] tag and no "not/partly restored" note. With no net, or
            # a refused restore, the edits stay in the tree (pxx >= 2.9.3 also
            # prints diff_lines= for a loop, so the count is real).
            restored = net is not None and not _NOT_RESTORED.search(output)
            changed = diff_lines > 0 and not restored
        return CoderResult(
            changed=changed,
            summary=summary[:500],
            diff_lines=diff_lines,
            committed=committed,
            net_tag=_net_tag(net),
            commit_skipped=skipped,
            exit_code=returncode,
        )


class CommandGate:
    """Run a shell gate command; parse its output into a violation list.

    Default parser lifts pytest ``FAILED ...`` lines (already collect-all
    friendly) plus any ``UI ACCEPTANCE FAIL`` / `` - `` bullet lines from the
    on-screen acceptance script. Non-zero exit with no parsed lines still fails
    closed with the raw tail as a single violation. A custom ``parser`` may be
    supplied for other gates.
    """

    def __init__(self, *, cwd: str, shell: bool = True, parser=None, timeout_s: float = 300.0):
        # ``shell=True`` (default) runs ``task.gate_command`` through a shell, so
        # the gate command must be an operator-configured, trusted string (it is,
        # in the SoftLoop contract — gate commands come from the operator's Task,
        # never from model output). Pass ``shell=False`` for any caller that
        # builds a gate command from non-operator input.
        self._cwd = cwd
        self._shell = shell
        self._parser = parser or _default_violations
        self._timeout = timeout_s

    def check(self, task: Task) -> GateResult:
        try:
            proc = self._invoke(task.gate_command)
        except subprocess.TimeoutExpired as exc:
            # A gate that hangs is a fail-closed verification failure, not a
            # crash — surface it as a violation so the ladder can act.
            tail = _tail(_decode(exc.output) + _decode(exc.stderr))
            return GateResult(
                passed=False,
                violations=(f"gate timed out after {self._timeout}s",),
                raw_tail=tail,
            )
        except OSError as exc:
            return GateResult(passed=False, violations=(f"gate failed to launch: {exc}",))
        output = proc.stdout + proc.stderr
        if proc.returncode == 0:
            return GateResult(passed=True, raw_tail=_tail(output))
        violations = self._parser(output)
        if not violations:
            violations = (f"gate exited {proc.returncode} with no parsed failures",)
        return GateResult(passed=False, violations=violations, raw_tail=_tail(output))

    def _invoke(self, command: str):  # pragma: no cover - I/O
        args = command if self._shell else shlex.split(command)
        return subprocess.run(
            args,
            cwd=self._cwd,
            shell=self._shell,
            capture_output=True,
            text=True,
            timeout=self._timeout,
            check=False,
        )


@dataclass(frozen=True)
class VisionPolicy:
    """Where the vision judge runs. Operator-supplied, never tracked.

    Mirrors :class:`LanePolicy`: an endpoint and a model id come from env/CLI,
    not from repository config, so a checked-in file can never point the judge
    at an unexpected host.
    """

    model: str
    endpoint: str
    #: Seconds to wait for one assessment. A judge that hangs must not hang the
    #: loop -- on timeout this seam abstains (see :class:`OllamaVisionJudge`).
    timeout_s: float = 120.0
    #: Display to capture. Left explicit rather than inherited from the ambient
    #: environment so a headless service cannot silently grab the wrong screen.
    display: str | None = None
    api_key: str = "not-needed"


class OllamaVisionJudge:
    """On-screen acceptance via a local vision model (Ollama-compatible).

    Answers what a text gate cannot: is the built UI *visibly* wrong -- clipped,
    tiny, duplicated, empty? It grabs the current screen and asks the model for a
    verdict against the task's goal.

    **This seam is ADVISORY and fails OPEN, by contract.** Per
    :class:`~psoperator.harness.protocols.VisionJudge`, an unavailable judge
    returns ``acceptable=True`` with no findings. That is deliberate and is the
    *only* seam allowed to do so: a missing screenshot library, a dead endpoint,
    or a slow model must not block a change whose executed tests already passed.
    Every other gate in this harness fails closed.

    The inverse matters too: a judge that cannot see must never *invent* a
    finding. When capture or inference fails we abstain and say why in
    ``findings`` only when we have a real verdict -- never a fabricated defect.
    """

    #: Asked verbatim; kept short because small VLMs drift on long instructions.
    PROMPT = (
        "You are checking a screenshot of a desktop application for VISIBLE defects.\n"
        "Task the app was built for: {goal}\n\n"
        "Answer on two lines, exactly:\n"
        "VERDICT: OK or PROBLEM\n"
        "FINDINGS: a comma-separated list, or the word none\n\n"
        "Report ONLY what you can see: text clipped or cut off, widgets overlapping, "
        "controls too small to read, duplicated elements, an empty or blank window. "
        "Do not comment on colours, styling, or wording."
    )

    def __init__(self, policy: VisionPolicy) -> None:
        self._policy = policy

    @classmethod
    def from_config(cls, cfg: Any) -> "OllamaVisionJudge":
        """Build the judge from PSOperatorConfig (VLM seam -> psrouter)."""
        endpoint = cfg.vlm_endpoint or cfg.model_endpoint
        api_key = getattr(cfg, "vlm_api_key", "not-needed")
        if api_key == "not-needed" and endpoint == cfg.model_endpoint:
            api_key = cfg.model_api_key
        return cls(
            VisionPolicy(
                model=cfg.vlm_model or cfg.model_name,
                endpoint=endpoint,
                timeout_s=cfg.vlm_timeout_s,
                api_key=api_key,
            )
        )

    def assess(self, task: Task) -> JudgeResult:  # pragma: no cover - I/O
        shot = self._capture()
        if shot is None:
            return JudgeResult(acceptable=True)  # abstain: cannot see
        reply = self._ask(self.PROMPT.format(goal=task.goal), shot)
        if reply is None:
            return JudgeResult(acceptable=True)  # abstain: no verdict
        return self._parse(reply)

    # -- seams kept separate so each can be tested without the others ----------

    def _capture(self) -> str | None:
        """Base64 PNG of the primary screen, or None if capture is impossible."""
        try:
            import base64
            import io
            import os

            import mss
            from PIL import Image
        except ImportError:
            return None
        try:
            # DISPLAY is process-wide. Override it only for this capture, and hold
            # the lock so a concurrent judge cannot capture under our display (or
            # we under its) and send that screen to its own endpoint.
            with _DISPLAY_LOCK:
                prior = os.environ.get("DISPLAY")
                try:
                    if self._policy.display:
                        os.environ["DISPLAY"] = self._policy.display
                    with mss.mss() as sct:
                        raw = sct.grab(sct.monitors[1])
                finally:
                    if prior is None:
                        os.environ.pop("DISPLAY", None)
                    else:
                        os.environ["DISPLAY"] = prior
            img = Image.frombytes("RGB", raw.size, raw.bgra, "raw", "BGRX")
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            return base64.b64encode(buf.getvalue()).decode()
        except Exception:
            return None

    def _ask(self, prompt: str, image_b64: str) -> str | None:
        import json
        import urllib.request

        body = {
            "model": self._policy.model,
            "temperature": 0,
            "max_tokens": 300,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {
                            "type": "image_url",
                            "image_url": {"url": f"data:image/png;base64,{image_b64}"},
                        },
                    ],
                }
            ],
        }
        base = self._policy.endpoint.rstrip("/")
        url = f"{base}/chat/completions" if base.endswith("/v1") else f"{base}/v1/chat/completions"
        # Building the request (an empty or malformed endpoint) and reading the
        # reply (a null or non-object message) fail like a dead endpoint: abstain.
        try:
            parsed = urllib.parse.urlparse(url)
            host = parsed.hostname or ""
            if (
                parsed.scheme not in ("http", "https")
                or parsed.username
                or parsed.password
                or not _is_local_or_lan_host(host)
            ):
                return None
            headers = {"Content-Type": "application/json"}
            if self._policy.api_key and self._policy.api_key != "not-needed":
                headers["Authorization"] = f"Bearer {self._policy.api_key}"
            req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
            # ProxyHandler({}) + _NoRedirect keep base64 screenshots off ambient
            # HTTP_PROXY hosts and redirect targets.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
            with opener.open(req, timeout=self._policy.timeout_s) as resp:
                msg = json.loads(resp.read())["choices"][0]["message"]
            # Reasoning models can put the text in reasoning_content, leaving
            # content None, empty, or not text at all.
            text = msg.get("content")
            if not isinstance(text, str) or not text.strip():
                text = msg.get("reasoning_content")
        except Exception:
            return None
        return text if isinstance(text, str) and text else None

    @staticmethod
    def _parse(reply: str) -> JudgeResult:
        """VERDICT/FINDINGS lines -> JudgeResult.

        Unparseable output ABSTAINS rather than guessing. A judge that cannot be
        read is not a judge that found a problem -- conflating the two turns a
        model quirk into a fabricated defect.
        """
        findings: list[str] = []
        for line in (reply or "").splitlines():
            s = line.strip()
            low = s.lower()
            if low.startswith("findings:"):
                body = s.split(":", 1)[1].strip()
                if body and body.lower() not in {"none", "n/a", "-"}:
                    findings = [f.strip() for f in body.split(",") if f.strip()]
        token = parse_verdict_token(reply)
        if token is None:
            return JudgeResult(acceptable=True)  # abstain: no readable verdict
        if token == "PROBLEM":
            return JudgeResult(
                acceptable=False, findings=tuple(findings) or ("unspecified visual defect",)
            )
        return JudgeResult(acceptable=True, findings=tuple(findings))


class PxxReviewer:
    """The local review tier: ``pxx review --since <base>`` on the task's change
    (plain ``pxx review`` -- the uncommitted diff -- when no base is known).

    pxx exits 0 for APPROVE and 2 for REVISE (per its docs). This adapter maps
    that to a ReviewResult and lifts finding lines from the output. It runs on
    the same repo the coder just edited, needs no paid service, and is the
    filter that keeps the PR-gate reviewer's quota for changes worth its time.
    A launch/timeout failure abstains (fail-open) — the advisory tier must not
    block a gate-verified change if the local reviewer itself is broken.
    """

    def __init__(
        self,
        policy: "LanePolicy",
        *,
        cwd: str,
        pxx_bin: str = "pxx",
        lane: Lane = Lane.STANDARD,
        timeout_s: float = 600.0,
        parser=None,
    ) -> None:
        self._policy = policy
        self._cwd = cwd
        self._pxx = pxx_bin
        self._lane = lane
        self._timeout = timeout_s
        self._parser = parser or _default_review_findings

    def review(self, task: Task, *, since: str | None = None) -> ReviewResult:
        try:
            proc = self._invoke(since)
        except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
            # Abstain, never abort: TimeoutExpired/OSError = a broken reviewer;
            # ValueError = an unmapped reviewer lane in a partial LanePolicy. The
            # local reviewer is a fail-open advisory seam, so a config gap here
            # must not abort a gate-passing unattended run (Greptile P1).
            return ReviewResult(
                approved=True, reviewed=False, note=f"reviewer did not run ({type(exc).__name__})"
            )
        output = proc.stdout + proc.stderr
        if proc.returncode == 0:
            verdict = _verdict(proc.stdout)
            if verdict == "APPROVE":
                return ReviewResult(approved=True)
            # Only an explicit APPROVE header is a review that passed. pxx's
            # advisory review exits 0 with `verdict: NO_REVIEW` when the
            # reviewer model was unavailable, and an empty or garbled reply
            # has no verdict at all: neither is a review (CodeRabbit).
            return ReviewResult(
                approved=True,
                reviewed=False,
                note=f"reviewer gave no APPROVE (verdict: {verdict or 'missing'})",
            )
        if proc.returncode == _PXX_EXIT_USAGE:
            # pxx review found no diff to review. After a committing coder that
            # meant every change "passed" a review that never happened -- it is
            # now reported as not reviewed, never as an approval.
            return ReviewResult(
                approved=True, reviewed=False, note="nothing to review (pxx exit 64)"
            )
        if proc.returncode != 2:
            # Only exit 2 is pxx's REVISE verdict; any other nonzero is an
            # execution failure (crash, interrupt), not a revision request.
            # Abstain rather than trigger a spurious review-fix loop — this is
            # a fail-open advisory seam.
            return ReviewResult(
                approved=True, reviewed=False, note=f"reviewer failed (pxx exit {proc.returncode})"
            )
        return ReviewResult(approved=False, findings=self._parser(output))

    def _invoke(self, since: str | None = None):  # pragma: no cover - I/O
        import os

        env = os.environ.copy()
        env.update(
            {
                "PXX_PROVIDER": self._policy.provider_for(self._lane),
                "PXX_BASE_URL": self._policy.endpoint_for(self._lane),
                "PXX_MODEL": self._policy.model_for(self._lane),
            }
        )
        return subprocess.run(
            [self._pxx, "review", *(["--since", since] if since else [])],
            cwd=self._cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=self._timeout,
            check=False,
        )


def _default_review_findings(output: str) -> tuple[str, ...]:
    """Lift findings from a pxx review, format-agnostically.

    pxx review emits a terse ``verdict: APPROVE|REVISE`` and, on REVISE, its
    reasoning as prose (not always bulleted). So: prefer structured bullet /
    ``finding:`` lines when present; otherwise fall back to the actual review
    text (every non-empty line that isn't the verdict), so the evidence carries
    the real reason rather than a generic placeholder. Empty output -> a single
    honest 'REVISE (no detail)' marker.
    """
    structured: list[str] = []
    prose: list[str] = []
    for line in output.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith(("- ", "* ")):
            structured.append(s[2:].strip())
        elif s.lower().startswith("finding:"):
            structured.append(s.split(":", 1)[1].strip())
        elif not s.lower().startswith("verdict:"):
            prose.append(s)
    found = structured or prose or ["REVISE (no detail)"]
    seen: dict[str, None] = {}
    for item in found:
        seen.setdefault(item, None)
    return tuple(seen)


def _default_violations(output: str) -> tuple[str, ...]:
    found: list[str] = []
    for line in output.splitlines():
        s = line.strip()
        if s.startswith("FAILED "):
            found.append(s[len("FAILED ") :].split(" - ")[0].strip())
        elif s.startswith("- "):  # ui_acceptance.py bullet
            found.append(s[2:].strip())
    # de-dupe, preserve order
    seen: dict[str, None] = {}
    for item in found:
        seen.setdefault(item, None)
    return tuple(seen)


def _tail(output: str, lines: int = 8) -> str:
    return "\n".join(output.strip().splitlines()[-lines:])


def _decode(chunk) -> str:
    """TimeoutExpired.output/stderr may be bytes, str, or None."""
    if chunk is None:
        return ""
    return chunk.decode(errors="replace") if isinstance(chunk, bytes) else str(chunk)
