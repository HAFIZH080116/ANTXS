"""Regression tests for ANTXS pre-publication security audit remediations."""

from __future__ import annotations

import json
import secrets
import socket
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from antxs.adapters.code.analyzers import GitleaksAdapter, GosecAdapter, SemgrepAdapter
from antxs.core.engine import ANTXSEngine
from antxs.core.exceptions import ScopeError
from antxs.core.models import (
    ResolvedTarget,
    ScanProfile,
    ScopeDefinition,
    TargetType,
    ToolInfo,
    ToolStatus,
)
from antxs.core.subprocess_runner import SubprocessResult
from antxs.dashboard.server import create_dashboard_app
from antxs.engines.base_engine import EngineContext, HttpSnapshot
from antxs.engines.xss_engine import check_safe_marker_reflection
from antxs.security.http_client import (
    ScopedHTTPTransport,
    ScopePinnedNetworkBackend,
    create_scoped_http_transport,
)
from antxs.security.scope import ScopeManager


def test_cidr_blocks_cloud_metadata_even_with_allow_internal() -> None:
    mgr = ScopeManager()
    for bad_cidr in (
        "169.254.169.0/24",
        "169.254.170.0/24",
        "100.100.100.0/24",
        "fd00:ec2::/112",
        "fd00:ec2::200/120",
        "::ffff:169.254.169.0/120",
    ):
        with pytest.raises(ScopeError) as exc_info:
            mgr.validate_target(bad_cidr, allow_internal=True)
        assert "metadata" in exc_info.value.message.lower()

    # Note: fd00:ec2::/120 covers ::00–::ff and does not contain fd00:ec2::254 (0x0254).
    # Verify non-metadata internal CIDRs remain allowed only when allow_internal=True.
    for good_cidr in ("10.0.0.0/24", "192.168.1.0/24", "fd00:ec2::/120"):
        res = mgr.validate_target(good_cidr, allow_internal=True)
        assert res.target_type == TargetType.CIDR
        assert res.is_internal is True
        with pytest.raises(ScopeError):
            mgr.validate_target(good_cidr, allow_internal=False)


def test_gosec_uses_validated_target_cwd_and_rejects_invalid_target(tmp_path: Path) -> None:
    target_dir = tmp_path / "go-proj"
    target_dir.mkdir()
    target = ScopeManager().validate_target(str(target_dir))
    adapter = GosecAdapter()
    fake_info = ToolInfo(
        name="gosec",
        display_name="Gosec",
        category="code",
        binary="gosec",
        binary_path="/usr/local/bin/gosec",
        status=ToolStatus.AVAILABLE,
        supported_targets=[TargetType.LOCAL_PATH],
        supported_profiles=[ScanProfile.STANDARD],
        description="Gosec",
    )
    fake_res = SubprocessResult(
        command=["/usr/local/bin/gosec", "-fmt=json", "-quiet", "./..."],
        returncode=0,
        stdout='{"Issues": []}',
        stderr="",
        duration_seconds=0.1,
    )
    with (
        patch.object(adapter, "detect", return_value=fake_info),
        patch("antxs.adapters.base.run_safe_subprocess", return_value=fake_res) as mock_run,
    ):
        result = adapter.execute(target, profile=ScanProfile.STANDARD)

    assert result.success is True
    assert mock_run.call_count == 1
    assert mock_run.call_args.kwargs["cwd"] == target_dir.resolve()

    # Missing or file target must fail closed rather than falling back to caller CWD
    file_target = target_dir / "main.go"
    file_target.write_text("package main\n", encoding="utf-8")
    resolved_file = ResolvedTarget(
        raw_input=str(file_target),
        normalized=str(file_target),
        target_type=TargetType.LOCAL_PATH,
    )
    with pytest.raises(ValueError):
        adapter.get_working_dir(resolved_file)
    with pytest.raises(ValueError):
        adapter.build_command(
            "/usr/local/bin/gosec", resolved_file, profile=ScanProfile.STANDARD, output_dir=tmp_path
        )


def test_dns_rebinding_pinning_blocks_second_resolution_to_metadata() -> None:
    mgr = ScopeManager()
    inner = MagicMock()
    inner.connect_tcp.return_value = MagicMock()
    backend = ScopePinnedNetworkBackend(mgr, allow_internal=False, inner=inner)

    first_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    rebind_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]

    with patch(
        "antxs.security.dns_resolver.socket.getaddrinfo",
        side_effect=[first_dns, rebind_dns],
    ):
        # First connection pins and dials exact validated public IP (not hostname)
        backend.connect_tcp("rebind.example.test", 443)
        assert inner.connect_tcp.call_count == 1
        assert inner.connect_tcp.call_args.args[0] == "93.184.216.34"

        # Second resolution rebinds to metadata IP -> blocked BEFORE dialing
        with pytest.raises(ScopeError):
            backend.connect_tcp("rebind.example.test", 443)
        assert inner.connect_tcp.call_count == 1

    # Literal IPv4-mapped IPv6 metadata and redirect targets blocked
    with pytest.raises(ScopeError):
        backend.connect_tcp("::ffff:169.254.169.254", 80)

    transport = create_scoped_http_transport(mgr, allow_internal=False)
    try:
        assert isinstance(transport, ScopedHTTPTransport)
        assert isinstance(transport.network_backend, ScopePinnedNetworkBackend)
        assert transport.max_keepalive_connections == 0
    finally:
        transport.close()

    origin = mgr.validate_target("https://example.com/")
    assert mgr.is_redirect_in_scope(origin, "http://169.254.169.254/latest/")[0] is False
    assert mgr.is_redirect_in_scope(origin, "http://127.0.0.1/admin")[0] is False


def test_semgrep_requires_local_ruleset_or_explicit_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    target = ScopeManager().validate_target(str(proj))
    adapter = SemgrepAdapter()
    monkeypatch.delenv("ANTXS_SEMGREP_CONFIG", raising=False)
    monkeypatch.delenv("ANTXS_SEMGREP_ALLOW_REGISTRY", raising=False)

    # Default & offline without local ruleset must refuse remote registry configs
    with pytest.raises(ValueError, match="Ruleset Semgrep lokal tidak ditemukan"):
        adapter.build_command(
            "/usr/bin/semgrep",
            target,
            profile=ScanProfile.STANDARD,
            output_dir=tmp_path,
            offline=False,
        )
    with pytest.raises(ValueError, match="Ruleset Semgrep lokal tidak ditemukan"):
        adapter.build_command(
            "/usr/bin/semgrep",
            target,
            profile=ScanProfile.STANDARD,
            output_dir=tmp_path,
            offline=True,
        )

    skipped = adapter.execute(target, profile=ScanProfile.STANDARD, offline=True)
    assert skipped.skipped is True and skipped.success is True

    # Local .semgrep.yml uses local path without contacting registry
    local_rule = proj / ".semgrep.yml"
    local_rule.write_text("rules: []\n", encoding="utf-8")
    cmd_local = adapter.build_command(
        "/usr/bin/semgrep", target, profile=ScanProfile.STANDARD, output_dir=tmp_path, offline=True
    )
    assert cmd_local[cmd_local.index("--config") + 1] == str(local_rule.resolve())
    local_rule.unlink()

    # Explicit opt-in online allows registry auto only when not offline
    monkeypatch.setenv("ANTXS_SEMGREP_ALLOW_REGISTRY", "1")
    cmd_optin = adapter.build_command(
        "/usr/bin/semgrep", target, profile=ScanProfile.STANDARD, output_dir=tmp_path, offline=False
    )
    assert cmd_optin[cmd_optin.index("--config") + 1] == "auto"
    with pytest.raises(ValueError):
        adapter.build_command(
            "/usr/bin/semgrep",
            target,
            profile=ScanProfile.STANDARD,
            output_dir=tmp_path,
            offline=True,
        )


def test_gitleaks_keeps_sensitive_file_findings_and_masks_paths(tmp_path: Path) -> None:
    proj = tmp_path / "repo"
    proj.mkdir()
    target = ScopeManager().validate_target(str(proj))
    adapter = GitleaksAdapter()

    entries = [
        {
            "RuleID": "dotenv-secret",
            "File": str(proj / ".env"),
            "StartLine": 1,
            "Secret": "SECRET_ENV_VAL",
        },
        {
            "RuleID": "dotenv-prod",
            "File": str(proj / ".env.production"),
            "StartLine": 2,
            "Secret": "SECRET_PROD_VAL",
        },
        {
            "RuleID": "private-key",
            "File": str(proj / "id_rsa"),
            "StartLine": 1,
            "Secret": "SECRET_KEY_VAL",
        },
        {
            "RuleID": "pem-key",
            "File": str(proj / "tls.pem"),
            "StartLine": 3,
            "Secret": "SECRET_PEM_VAL",
        },
        {
            "RuleID": "cred-json",
            "File": str(proj / "credentials.json"),
            "StartLine": 4,
            "Secret": "SECRET_CRED_VAL",
        },
        {
            "RuleID": "generic-key",
            "File": str(proj / "app.py"),
            "StartLine": 5,
            "Secret": "SECRET_APP_VAL",
        },
    ]
    (tmp_path / "gitleaks.json").write_text(json.dumps(entries), encoding="utf-8")
    findings = adapter.parse_output("", "", target=target, output_dir=tmp_path)

    assert len(findings) == 6
    all_text = " ".join(f.location + " " + f.evidence + " " + f.description for f in findings)
    for leaked in (
        "SECRET_ENV_VAL",
        "SECRET_PROD_VAL",
        "SECRET_KEY_VAL",
        "SECRET_PEM_VAL",
        "SECRET_CRED_VAL",
        "SECRET_APP_VAL",
        ".env.production",
        "id_rsa",
        "tls.pem",
        "credentials.json",
        str(proj),
    ):
        assert leaked not in all_text
    assert sum(1 for f in findings if f.location.startswith("[SENSITIVE_FILE]:")) == 5
    assert any(f.location == "app.py:5" for f in findings)


def test_xss_safe_marker_applies_rate_limit_delay_between_requests() -> None:
    target = ResolvedTarget(
        raw_input="http://127.0.0.1:8080/search?a=1&b=2&c=3",
        normalized="http://127.0.0.1:8080/search?a=1&b=2&c=3",
        target_type=TargetType.URL,
        host="127.0.0.1",
        port=8080,
        is_internal=True,
    )
    snap = HttpSnapshot(
        url=target.normalized,
        final_url=target.normalized,
        status_code=200,
        headers={},
        body="",
        content_type="text/html",
    )
    ctx = EngineContext(
        target=target,
        scope_manager=ScopeManager(
            ScopeDefinition(allow_internal=True, allowed_urls=["http://127.0.0.1:8080/"])
        ),
        profile=ScanProfile.ADVANCED,
        authorize_active=True,
        allow_internal=True,
        rate_limit_rps=4.0,
        http_snapshot=snap,
    )
    mock_resp = MagicMock()
    mock_resp.headers = {"content-type": "text/html"}
    mock_resp.text = "<html>ok</html>"
    mock_client = MagicMock()
    mock_client.get.return_value = mock_resp
    mock_client.__enter__.return_value = mock_client

    with (
        patch("antxs.engines.xss_engine.httpx.Client", return_value=mock_client),
        patch("antxs.engines.xss_engine.time.sleep") as mock_sleep,
    ):
        _findings, tested = check_safe_marker_reflection(ctx)

    assert tested == 3
    assert mock_sleep.call_count == 2
    assert mock_sleep.call_args.args[0] == pytest.approx(0.25)


def test_dashboard_ephemeral_token_blocks_missing_and_invalid_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTXS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ANTXS_REPORT_DIR", str(tmp_path / "reports"))
    engine = ANTXSEngine(config_path=tmp_path / "config.yaml")

    # Fail-closed construction: empty or whitespace tokens must raise ValueError
    empty_tok = ""
    blank_tok = " " * 3
    with pytest.raises(ValueError):
        create_dashboard_app(engine, auth_token=empty_tok)
    with pytest.raises(ValueError):
        create_dashboard_app(engine, auth_token=blank_tok)
    with pytest.raises(ValueError):
        create_dashboard_app(engine, auth_token=None)  # type: ignore[arg-type]

    dash_tok = secrets.token_urlsafe(16)
    client = TestClient(
        create_dashboard_app(engine, auth_token=dash_tok), base_url="http://127.0.0.1:8765"
    )

    assert client.get("/").status_code == 200
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/scans").status_code == 401
    assert client.get("/reports/scan-20260101-000000-abcdef/html").status_code == 401
    assert client.get("/api/overview", headers={"X-ANTXS-Token": "wrong"}).status_code == 401
    assert client.get("/api/overview", headers={"X-ANTXS-Token": dash_tok}).status_code == 200
    assert client.post("/api/auth", headers={"X-ANTXS-Token": "wrong"}).status_code == 401

    auth_res = client.post("/api/auth", headers={"X-ANTXS-Token": dash_tok})
    assert auth_res.status_code == 200
    assert "httponly" in auth_res.headers["set-cookie"].lower()
    assert "samesite=strict" in auth_res.headers["set-cookie"].lower()
    assert client.get("/api/overview").status_code == 200

    # Invalid cookie must still be rejected
    bad_cookie_client = TestClient(
        create_dashboard_app(engine, auth_token=dash_tok),
        base_url="http://127.0.0.1:8765",
        cookies={"antxs_dash_token": "wrong-cookie"},
    )
    assert bad_cookie_client.get("/api/overview").status_code == 401

    # Verify JS checks authRes.ok and does not call APIs on failed auth
    app_js = (Path(__file__).resolve().parents[2] / "src/antxs/dashboard/static/app.js").read_text(
        encoding="utf-8"
    )
    assert "if (!authRes.ok)" in app_js
    assert "if (!authenticated) return;" in app_js
