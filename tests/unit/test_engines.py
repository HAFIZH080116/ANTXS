"""Unit tests for built-in defensive engines using local fixtures and loopback server."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from antxs.core.models import ScanProfile, Severity
from antxs.engines.api_engine import inspect_jwt_configuration, run_api_schema_scan
from antxs.engines.code_engine import run_local_code_scan
from antxs.engines.web_passive import run_web_passive_scan
from antxs.security.scope import ScopeManager


def _make_dummy_jwt(header: dict[str, object], payload: dict[str, object]) -> str:
    def enc(obj: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{enc(header)}.{enc(payload)}.fakesig"


def test_jwt_configuration_inspector() -> None:
    tok = _make_dummy_jwt({"alg": "none", "typ": "JWT"}, {"sub": "demo"})
    findings = inspect_jwt_configuration(tok, asset="api.example")
    titles = [f.title for f in findings]
    assert any("none" in t.lower() for t in titles)
    assert any("missing recommended claims" in t.lower() for t in titles)
    assert all("fakesig" not in f.evidence for f in findings)


def test_openapi_schema_scan_local_fixture(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Demo API", "version": "1.0"},
        "servers": [{"url": "http://api.example.org/v1"}],
        "paths": {
            "/users": {
                "delete": {
                    "parameters": [
                        {"name": "api_key", "in": "query", "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "ok"}},
                },
                "get": {"deprecated": True, "responses": {"200": {"description": "ok"}}},
            }
        },
    }
    spec_file = tmp_path / "openapi.json"
    spec_file.write_text(json.dumps(spec), encoding="utf-8")
    target = ScopeManager().validate_target(str(spec_file))
    res = run_api_schema_scan(target)
    assert res.success is True
    titles = " | ".join(f.title for f in res.findings)
    assert "Unencrypted HTTP" in titles
    assert "No Authentication Schemes" in titles
    assert "Unauthenticated Mutating Endpoint" in titles
    assert "Sensitive Parameter in Query String" in titles
    assert "Deprecated API Endpoint" in titles


def test_local_code_engine_skips_sensitive_files_and_redacts(tmp_path: Path) -> None:
    # Sensitive file that MUST be skipped completely
    (tmp_path / ".env").write_text("SECRET_DO_NOT_READ=supersecret999\n", encoding="utf-8")
    # Python file with static hygiene findings
    (tmp_path / "vuln_sample.py").write_text(
        "import subprocess, yaml, requests\n"
        "API_TOKEN = 'ghp_123456789012345678901234567890123456'\n"
        "def run(x):\n"
        "    subprocess.run(x, shell=True)\n"
        "    yaml.load(x)\n"
        "    requests.get('https://example.com', verify=False)\n",
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nUSER root\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("requests>=2.0\n", encoding="utf-8")

    target = ScopeManager().validate_target(str(tmp_path))
    res = run_local_code_scan(target)
    assert res.success is True
    assert res.metadata["skipped_sensitive_files"] >= 1
    titles = " | ".join(f.title for f in res.findings)
    assert "shell=True" in titles
    assert "yaml.load" in titles
    assert "verify=False" in titles
    assert "GitHub Token Pattern" in titles
    assert ":latest" in titles
    assert "Root" in titles
    assert "Unpinned" in titles
    # Ensure secret values are NEVER stored in findings or evidence
    combined = " ".join(f.evidence + f.description for f in res.findings)
    assert "supersecret999" not in combined
    assert "ghp_123456789012345678901234567890123456" not in combined


def test_web_passive_against_local_loopback_server() -> None:
    class DemoHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/.well-known/security.txt":
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "DemoServer/1.2")
            self.send_header("Set-Cookie", "sessionid=secretcookieval123")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(b"<html><body>Hello</body></html>")

        def do_OPTIONS(self) -> None:
            self.send_response(200)
            self.send_header("Allow", "GET, POST, TRACE")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), DemoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        mgr = ScopeManager()
        target = mgr.validate_target(f"http://127.0.0.1:{port}/", allow_internal=True)
        res = run_web_passive_scan(
            target, mgr, profile=ScanProfile.STANDARD, allow_internal=True, rate_limit_rps=10.0
        )
        assert res.success is True
        titles = " | ".join(f.title for f in res.findings)
        assert "Content-Security-Policy" in titles
        assert "Cookie 'sessionid'" in titles
        assert "Overly Permissive CORS" in titles
        assert "Risky HTTP Methods" in titles
        assert any(f.severity == Severity.HIGH for f in res.findings)
        # Ensure cookie value is redacted!
        assert all("secretcookieval123" not in f.evidence for f in res.findings)
    finally:
        server.shutdown()
        server.server_close()
