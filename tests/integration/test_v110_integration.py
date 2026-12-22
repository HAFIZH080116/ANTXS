"""Integration tests for ANTXS v1.1.0 DB migration, orchestrator, and dashboard."""

from __future__ import annotations

import json
import secrets
import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from antxs.core.engine import ANTXSEngine
from antxs.core.exceptions import AuthorizationRequiredError
from antxs.core.models import (
    ScanConfig,
    ScanProfile,
)
from antxs.dashboard.server import create_dashboard_app
from antxs.database.manager import SCHEMA_VERSION, DatabaseManager
from antxs.engines.base_engine import HttpSnapshot


def test_database_migrates_v1_schema_to_v2_preserving_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO schema_meta (key, value) VALUES ('schema_version', '1');
        CREATE TABLE scans (
            scan_id TEXT PRIMARY KEY, target TEXT NOT NULL, normalized_target TEXT NOT NULL,
            target_type TEXT NOT NULL, profile TEXT NOT NULL, status TEXT NOT NULL,
            started_at TEXT NOT NULL, finished_at TEXT, duration_seconds REAL DEFAULT 0.0,
            antxs_version TEXT NOT NULL, scope_summary_json TEXT NOT NULL,
            authorization_recorded INTEGER DEFAULT 0, authorization_reference TEXT,
            tools_executed_json TEXT NOT NULL, tools_skipped_json TEXT NOT NULL,
            severity_counts_json TEXT NOT NULL, total_findings INTEGER DEFAULT 0,
            report_paths_json TEXT NOT NULL, limitations_json TEXT NOT NULL,
            errors_json TEXT NOT NULL
        );
        CREATE TABLE findings (
            finding_id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
            title TEXT NOT NULL, affected_asset TEXT NOT NULL, location TEXT NOT NULL,
            discovery_tool TEXT NOT NULL, discovery_tools_json TEXT NOT NULL,
            severity TEXT NOT NULL, confidence TEXT NOT NULL, risk_score REAL DEFAULT 0.0,
            evidence TEXT DEFAULT '', description TEXT DEFAULT '', impact TEXT DEFAULT '',
            remediation TEXT DEFAULT '', cve_ids_json TEXT NOT NULL, cwe_ids_json TEXT NOT NULL,
            cvss_score REAL, cvss_source TEXT, epss_score REAL, kev_listed INTEGER DEFAULT 0,
            owasp_top10_json TEXT NOT NULL, owasp_asvs_json TEXT NOT NULL,
            owasp_api_json TEXT NOT NULL, mitre_attack_json TEXT NOT NULL DEFAULT '[]',
            references_json TEXT NOT NULL, detected_at TEXT NOT NULL,
            verification_status TEXT NOT NULL, review_note TEXT,
            raw_metadata_json TEXT NOT NULL DEFAULT '{}'
        );
        INSERT INTO scans VALUES (
            'scan-20260101-000001-abcdef', 'example.com', 'example.com', 'domain', 'quick',
            'completed', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:05+00:00', 5.0,
            '1.0.2', '{}', 0, NULL, '[]', '[]', '{}', 1, '{}', '[]', '[]'
        );
        INSERT INTO findings VALUES (
            'ANTXS-LEGACY01', 'scan-20260101-000001-abcdef', 'fp-legacy-1',
            'Legacy Finding', 'example.com', 'https://example.com/', 'antxs-web-passive',
            '["antxs-web-passive"]', 'LOW', 'HIGH', 2.5, 'ev', 'desc', 'imp', 'rem',
            '[]', '[]', NULL, NULL, NULL, 0, '[]', '[]', '[]', '[]', '[]',
            '2026-01-01T00:00:02+00:00', 'suspected', NULL, '{}'
        );
        """
    )
    conn.commit()
    conn.close()

    db = DatabaseManager(db_path)
    scan = db.get_scan("scan-20260101-000001-abcdef", include_findings=True)
    assert scan is not None
    assert scan.total_findings == 1
    assert scan.category_counts == {}
    assert scan.correlation_groups == []
    assert scan.findings[0].finding_id == "ANTXS-LEGACY01"
    assert scan.findings[0].category == "general"
    assert scan.findings[0].detection_method == "heuristic"

    check_conn = sqlite3.connect(str(db_path))
    ver = check_conn.execute(
        "SELECT value FROM schema_meta WHERE key = 'schema_version'"
    ).fetchone()
    check_conn.close()
    assert ver is not None and ver[0] == str(SCHEMA_VERSION)


def test_orchestrator_advanced_requires_authorization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTXS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ANTXS_REPORT_DIR", str(tmp_path / "reports"))
    engine = ANTXSEngine(config_path=tmp_path / "config.yaml")

    with pytest.raises(AuthorizationRequiredError):
        engine.scan(
            ScanConfig(
                target=str(tmp_path),
                profile=ScanProfile.ADVANCED,
                authorize_deep=False,
                generate_reports=False,
            )
        )


def test_orchestrator_shares_single_http_snapshot_and_correlates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTXS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ANTXS_REPORT_DIR", str(tmp_path / "reports"))
    engine = ANTXSEngine(config_path=tmp_path / "config.yaml")

    snap = HttpSnapshot(
        url="http://127.0.0.1:9999/",
        final_url="http://127.0.0.1:9999/",
        status_code=200,
        headers={},
        set_cookie_headers=["session=secretvalue999"],
        body="<html><body><form method='POST'><script>x.innerHTML=y</script></form></body></html>",
        content_type="text/html",
    )

    with (
        patch(
            "antxs.core.orchestrator.fetch_http_snapshot",
            return_value=(snap, [], None),
        ) as mock_fetch,
        patch("antxs.core.orchestrator.run_dns_hygiene") as mock_dns,
        patch("antxs.core.orchestrator.run_tls_inspection") as mock_tls,
    ):
        from antxs.core.models import ToolExecutionResult

        mock_dns.return_value = ToolExecutionResult(
            tool_name="antxs-dns", tool_version="builtin-1.1", success=True, skipped=True
        )
        mock_tls.return_value = ToolExecutionResult(
            tool_name="antxs-tls", tool_version="builtin-1.1", success=True, skipped=True
        )
        record = engine.scan(
            ScanConfig(
                target="http://127.0.0.1:9999/",
                profile=ScanProfile.QUICK,
                allow_internal=True,
                enabled_tools=[
                    "antxs-web-passive",
                    "antxs-cookie-engine",
                    "antxs-request-security-engine",
                    "antxs-xss-engine",
                    "antxs-injection-engine",
                ],
                generate_reports=True,
                report_formats=["html", "json", "sarif"],
            )
        )

    assert mock_fetch.call_count == 1
    assert "cookie" in record.category_counts
    assert "xss" in record.category_counts
    assert len(record.correlation_groups) >= 1
    assert "secretvalue999" not in json.dumps(record.model_dump(mode="json"))
    html_out = Path(record.report_paths["html"]).read_text(encoding="utf-8")
    assert "Korelasi Risiko Lintas-Temuan" in html_out
    sarif_out = json.loads(Path(record.report_paths["sarif"]).read_text(encoding="utf-8"))
    assert "category" in sarif_out["runs"][0]["results"][0]["properties"]


def test_dashboard_compare_endpoint_and_no_innerhtml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTXS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ANTXS_REPORT_DIR", str(tmp_path / "reports"))
    engine = ANTXSEngine(config_path=tmp_path / "config.yaml")

    proj = tmp_path / "proj"
    proj.mkdir()
    target_file = proj / "app.py"
    target_file.write_text("DEBUG = True\n", encoding="utf-8")

    scan1 = engine.scan(
        ScanConfig(
            target=str(proj),
            enabled_tools=["antxs-code-engine"],
            generate_reports=False,
        )
    )
    target_file.write_text("DEBUG = True\nos_cmd = eval('1+1')\n", encoding="utf-8")
    scan2 = engine.scan(
        ScanConfig(
            target=str(proj),
            enabled_tools=["antxs-code-engine"],
            generate_reports=False,
        )
    )

    test_token = secrets.token_urlsafe(16)
    app = create_dashboard_app(engine, auth_token=test_token)
    client = TestClient(
        app,
        base_url="http://127.0.0.1:8765",
        headers={"X-ANTXS-Token": test_token},
    )

    ov = client.get("/api/overview")
    assert ov.status_code == 200
    assert "latest_categories" in ov.json()

    bad = client.get("/api/compare?base=../etc&target=invalid")
    assert bad.status_code == 400

    cmp_res = client.get(f"/api/compare?base={scan1.scan_id}&target={scan2.scan_id}")
    assert cmp_res.status_code == 200
    diff = cmp_res.json()
    assert diff["new_count"] >= 1
    assert diff["persistent_count"] >= 1

    app_js = (Path(__file__).resolve().parents[2] / "src/antxs/dashboard/static/app.js").read_text(
        encoding="utf-8"
    )
    assert "innerHTML" not in app_js
    assert "outerHTML" not in app_js
