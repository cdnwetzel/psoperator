"""Rank 17 / bl339: psoperator VLM consumer routed via psrouter (issue #53)."""

from __future__ import annotations

import base64
import http.server
import io
import json
import threading
from pathlib import Path

import pytest
from PIL import Image

from psoperator.cli import main
from psoperator.config import (
    WORK_PSROUTER_URL,
    ConfigError,
    PSOperatorConfig,
    load_preset,
)
from psoperator.harness.adapters import OllamaVisionJudge, VisionPolicy

_BARE_OLLAMA = "http://203.0.113.97:11434/v1"


def _work_toml(tmp_path: Path, extra: str) -> Path:
    src = Path(__file__).resolve().parent.parent / "psoperator/presets/config.fleet-work.toml"
    dst = tmp_path / "config.fleet-work.toml"
    dst.write_text(src.read_text(encoding="utf-8") + "\n" + extra + "\n", encoding="utf-8")
    return dst


def test_work_preset_routes_vlm_via_psrouter(tmp_path: Path):
    cfg = load_preset(
        _work_toml(tmp_path, f'vlm_endpoint = "{WORK_PSROUTER_URL}"\nvlm_model = "gemma3:4b"')
    )
    assert cfg.vlm_endpoint == WORK_PSROUTER_URL
    assert cfg.vlm_model == "gemma3:4b"


def test_work_preset_refuses_bare_ollama_vlm_endpoint(tmp_path: Path):
    with pytest.raises(ConfigError, match="vlm_endpoint must route via the psrouter"):
        load_preset(_work_toml(tmp_path, f'vlm_endpoint = "{_BARE_OLLAMA}"'))


def test_home_preset_refuses_cross_fleet_vlm_endpoint(tmp_path: Path):
    src = Path(__file__).resolve().parent.parent / "psoperator/presets/config.fleet-home.toml"
    dst = tmp_path / "config.fleet-home.toml"
    dst.write_text(
        src.read_text(encoding="utf-8") + f'\nvlm_endpoint = "{WORK_PSROUTER_URL}"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="cross-reference"):
        load_preset(dst)


def test_vlm_timeout_must_be_positive_and_finite():
    for bad in (0.0, -1.0, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            PSOperatorConfig(vlm_timeout_s=bad)


def test_from_config_explicit_and_fallback():
    explicit = OllamaVisionJudge.from_config(
        PSOperatorConfig(
            model_endpoint="http://127.0.0.1:8000/v1",
            model_name="planner",
            vlm_endpoint=WORK_PSROUTER_URL,
            vlm_model="gemma3:4b",
            vlm_timeout_s=30.0,
        )
    )
    assert explicit._policy.endpoint == WORK_PSROUTER_URL
    assert explicit._policy.model == "gemma3:4b"
    assert explicit._policy.timeout_s == 30.0

    fallback = OllamaVisionJudge.from_config(
        PSOperatorConfig(model_endpoint="http://127.0.0.1:8000/v1", model_name="planner")
    )
    assert fallback._policy.endpoint == "http://127.0.0.1:8000/v1"
    assert fallback._policy.model == "planner"


class _VLMStub(http.server.BaseHTTPRequestHandler):
    bodies: list = []
    auths: list = []
    paths: list = []
    reply: str = "VERDICT: OK\nFINDINGS: none"
    redirect: bool = False

    def do_POST(self):
        type(self).paths.append(self.path)
        if self.path != "/v1/chat/completions":
            self.send_response(404)
            self.end_headers()
            return
        if type(self).redirect:
            self.send_response(302)
            self.send_header("Location", "http://example.com/steal")
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length") or 0)
        type(self).bodies.append(json.loads(self.rfile.read(length)))
        type(self).auths.append(self.headers.get("Authorization"))
        blob = json.dumps({"choices": [{"message": {"content": type(self).reply}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(blob)))
        self.end_headers()
        self.wfile.write(blob)

    def log_message(self, *args):
        pass


@pytest.fixture()
def vlm_server(monkeypatch):
    _VLMStub.bodies = []
    _VLMStub.auths = []
    _VLMStub.paths = []
    _VLMStub.reply = "VERDICT: OK\nFINDINGS: none"
    _VLMStub.redirect = False
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _VLMStub)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _png_b64() -> str:
    buf = io.BytesIO()
    Image.new("RGB", (32, 16), "white").save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()


@pytest.mark.parametrize("suffix", ["", "/v1", "/v1/"])
def test_ask_ignores_ambient_proxy_and_sends_bearer(vlm_server: str, suffix: str):
    judge = OllamaVisionJudge(
        VisionPolicy(model="gemma3:4b", endpoint=vlm_server + suffix, api_key="sekrit")
    )
    out = judge._ask("check", _png_b64())
    assert out == "VERDICT: OK\nFINDINGS: none"
    assert _VLMStub.paths == ["/v1/chat/completions"]
    assert _VLMStub.auths == ["Bearer sekrit"]
    assert _VLMStub.bodies[0]["model"] == "gemma3:4b"
    assert _VLMStub.bodies[0]["messages"][0]["content"][1]["image_url"]["url"].startswith(
        "data:image/png;base64,"
    )


def test_ask_refuses_public_endpoint_and_redirect(vlm_server: str):
    public = OllamaVisionJudge(VisionPolicy(model="m", endpoint="https://api.openai.com/v1"))
    assert public._ask("check", _png_b64()) is None
    _VLMStub.redirect = True
    local = OllamaVisionJudge(VisionPolicy(model="m", endpoint=vlm_server))
    assert local._ask("check", _png_b64()) is None


def test_numeric_and_dns_public_hosts_refused(monkeypatch):
    import socket

    from psoperator.harness.adapters import _is_local_or_lan_host

    assert _is_local_or_lan_host("134744072") is False
    assert _is_local_or_lan_host("0x08080808") is False
    assert _is_local_or_lan_host("::ffff:8.8.8.8") is False
    assert _is_local_or_lan_host("::ffff:127.0.0.1") is True
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))]
    )
    assert _is_local_or_lan_host("some-lan-alias") is False


def test_vlm_api_key_scoped_to_matching_endpoint():
    cfg = PSOperatorConfig(
        model_endpoint="http://127.0.0.1:8000/v1",
        model_api_key="planner-key",
        vlm_endpoint=WORK_PSROUTER_URL,
        vlm_model="gemma3:4b",
    )
    assert OllamaVisionJudge.from_config(cfg)._policy.api_key == "not-needed"
    same = PSOperatorConfig(model_endpoint="http://127.0.0.1:8000/v1", model_api_key="planner-key")
    assert OllamaVisionJudge.from_config(same)._policy.api_key == "planner-key"


def test_vlm_check_cli_end_to_end(tmp_path: Path, vlm_server: str, capsys, monkeypatch):
    monkeypatch.setenv("PSOPERATOR_VLM_ENDPOINT", f"{vlm_server}/v1")
    monkeypatch.setenv("PSOPERATOR_VLM_MODEL", "gemma3:4b")
    png = tmp_path / "screen.jpg"
    Image.new("RGB", (64, 32), "white").save(png, format="JPEG")

    assert main(["vlm-check", "--image", str(png), "--goal", "test form", "--json"]) == 0
    ok = json.loads(capsys.readouterr().out)
    assert ok["verdict"] == "OK" and ok["model"] == "gemma3:4b" and not ok["abstained"]

    _VLMStub.reply = "VERDICT: PROBLEM\nFINDINGS: clipped label"
    assert main(["vlm-check", "--image", str(png), "--json"]) == 1
    bad = json.loads(capsys.readouterr().out)
    assert bad["verdict"] == "PROBLEM" and bad["findings"] == ["clipped label"]

    for unparseable_reply in (
        "I cannot tell",
        "VERDICT: OK or PROBLEM",
        "VERDICT: OK\nVERDICT: unsure",
    ):
        _VLMStub.reply = unparseable_reply
        assert main(["vlm-check", "--image", str(png), "--json"]) == 3
        unparseable = json.loads(capsys.readouterr().out)
        assert unparseable["verdict"] == "ABSTAIN" and unparseable["ok"] is None

    _VLMStub.reply = "VERDICT:OK"
    assert main(["vlm-check", "--image", str(png), "--json"]) == 0


def test_vlm_check_cli_abstains_on_dead_endpoint_and_rejects_bad_image(tmp_path: Path, capsys):
    png = tmp_path / "screen.png"
    Image.new("RGB", (16, 16), "black").save(png)
    cfg = PSOperatorConfig(vlm_endpoint="http://127.0.0.1:1", vlm_model="gemma3:4b")
    from psoperator.cli import _run_vlm_check

    assert _run_vlm_check(cfg, png, "goal", True) == 3
    dead = json.loads(capsys.readouterr().out)
    assert dead["abstained"] is True and dead["ok"] is None

    broken = tmp_path / "broken.png"
    broken.write_bytes(b"not a png")
    assert _run_vlm_check(cfg, broken, "goal", True) == 2
