"""Integration tests for ANTXS CLI commands and hardened local-only web dashboard."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from antxs.cli.app import app
from antxs.core.engine import ANTXSEngine
from antxs.dashboard.server import create_dashboard_app


def test_cli_core_workflow(tmp_path: Path, monkeypatch: object) -> None:
    monkeypatch.setenv("ANTXS_DATA_DIR", str(tmp_path / "data"))  # type: ignore[attr-defined]
    monkeypatch.setenv("ANTXS_REPORT_DIR", str(tmp_path / "reports"))  # type: ignore[attr-defined]
    runner = CliRunner()

    # Root welcome banner
    r0 = runner.invoke(app, [])
    assert r0.exit_code == 0
    assert "ANTXS" in r0.output

    # Version
    rv = runner.invoke(app, ["version"])
    assert rv.exit_code == 0
    assert "1.1.0" in rv.output

    # Doctor JSON
    rd = runner.invoke(app, ["doctor", "--json"])
    assert rd.exit_code == 0
    doc = json.loads(rd.output)
    assert "environment" in doc and "tools" in doc

    # Tools JSON
    rt = runner.invoke(app, ["tools", "--ready", "--json"])
    assert rt.exit_code == 0
    tools = json.loads(rt.output)
    assert any(t["name"] == "antxs-code-engine" for t in tools)

    # Scan fixture project (offline quick)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "demo.py").write_text("eval('1+1')\n", encoding="utf-8")
    rs = runner.invoke(
        app,
        [
            "scan",
            str(proj),
            "--offline",
            "--tools",
            "antxs-code-engine",
            "--format",
            "html,json",
            "--json",
        ],
    )
    assert rs.exit_code == 0
    scan_data = json.loads(rs.output)
    assert scan_data["total_findings"] >= 1
    fid = scan_data["findings"][0]["finding_id"]

    # Report latest & Finding review & History & Update check & Scope validate
    assert runner.invoke(app, ["report", "latest"]).exit_code == 0
    assert runner.invoke(app, ["history"]).exit_code == 0
    assert (
        runner.invoke(
            app, ["finding", "review", fid, "--status", "confirmed", "--note", "Reviewed"]
        ).exit_code
        == 0
    )
    assert runner.invoke(app, ["update", "check", "--json"]).exit_code == 0
    assert runner.invoke(app, ["scope", "validate", "example.com"]).exit_code == 0
    assert runner.invoke(app, ["scope", "validate", "169.254.169.254"]).exit_code != 0

    # Dashboard refuses non-loopback bind
    r_dash = runner.invoke(app, ["dashboard", "--host", "0.0.0.0"])  # noqa: S104  # intentionally asserts rejection
    assert r_dash.exit_code != 0


def test_dashboard_security_headers_and_routes(tmp_path: Path, monkeypatch: object) -> None:
    monkeypatch.setenv("ANTXS_DATA_DIR", str(tmp_path / "data"))  # type: ignore[attr-defined]
    monkeypatch.setenv("ANTXS_REPORT_DIR", str(tmp_path / "reports"))  # type: ignore[attr-defined]
    engine = ANTXSEngine()
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "sample.py").write_text("exec('pass')\n", encoding="utf-8")
    from antxs.core.models import ScanConfig

    scan = engine.scan(
        ScanConfig(
            target=str(proj),
            offline=True,
            enabled_tools=["antxs-code-engine"],
            report_formats=["html", "json"],
        )
    )
    fid = scan.findings[0].finding_id

    test_token = secrets.token_urlsafe(16)
    client = TestClient(
        create_dashboard_app(engine, auth_token=test_token),
        headers={"X-ANTXS-Token": test_token},
    )
    home = client.get("/")
    assert home.status_code == 200
    assert "Content-Security-Policy" in home.headers
    assert home.headers["X-Frame-Options"] == "DENY"
    assert home.headers["X-Content-Type-Options"] == "nosniff"

    # Host header DNS-rebinding rejection
    bad_host = client.get("/api/overview", headers={"host": "evil.example.com"})
    assert bad_host.status_code == 403

    # Cross-origin CSRF rejection on POST
    bad_origin = client.post(
        f"/api/findings/{fid}/review",
        json={"status": "confirmed"},
        headers={"origin": "https://evil.example.com"},
    )
    assert bad_origin.status_code == 403

    # Legitimate review update
    ok_review = client.post(
        f"/api/findings/{fid}/review",
        json={"status": "accepted_risk", "note": "Verified locally"},
        headers={"origin": "http://127.0.0.1:8765"},
    )
    assert ok_review.status_code == 200

    # Report download & path traversal guard
    ok_rep = client.get(f"/reports/{scan.scan_id}/html")
    assert ok_rep.status_code == 200
    bad_rep = client.get("/reports/../../etc/passwd/html")
    assert bad_rep.status_code in {400, 404}
