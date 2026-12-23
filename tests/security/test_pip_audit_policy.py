"""Unit tests for the transparent pip-audit policy wrapper and ImageMath reachability guard."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import pathlib
import sys
from datetime import UTC, datetime
from types import ModuleType
from typing import Any

import pytest

from antxs.core.models import (
    Confidence,
    ScanProfile,
    ScanRecord,
    ScanStatus,
    Severity,
    TargetType,
)
from antxs.findings.normalizer import create_finding
from antxs.reporting.pdf_report import generate_pdf_report

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SCRIPT_PATH = _REPO_ROOT / "scripts" / "check_pip_audit_policy.py"


def _load_policy_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_pip_audit_policy", _SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["check_pip_audit_policy"] = mod
    spec.loader.exec_module(mod)
    return mod


def _json_output(deps: list[dict[str, Any]]) -> str:
    return json.dumps({"dependencies": deps, "fixes": []})


def _pillow_vuln_payload(
    *,
    name: str = "pillow",
    version: str = "13.0.0",
    vuln_id: str = "CVE-2026-137940",
    aliases: list[str] | None = None,
    fix_versions: list[str] | None = None,
) -> str:
    return _json_output(
        [
            {
                "name": name,
                "version": version,
                "vulns": [
                    {
                        "id": vuln_id,
                        "aliases": ["GHSA-rr9w-vmjp-9cg9"] if aliases is None else aliases,
                        "fix_versions": [] if fix_versions is None else fix_versions,
                    }
                ],
            }
        ]
    )


def test_allowed_exact_cve_passes_with_temporary_risk_exception() -> None:
    mod = _load_policy_module()
    code, status, msg = mod.evaluate_policy(
        returncode=1,
        raw_stdout=_pillow_vuln_payload(),
        today=dt.date(2026, 12, 23),
        pillow_dependents={"reportlab"},
        src_hits=[],
        reportlab_hits=[],
    )
    assert code == 0
    assert status == "PASS WITH TEMPORARY RISK EXCEPTION"
    assert "BUKAN vulnerability-free" in msg

    # Boundary expiry date (2027-01-07 inclusive) and GHSA-primary alias shape
    code2, status2, _ = mod.evaluate_policy(
        returncode=1,
        raw_stdout=_pillow_vuln_payload(vuln_id="GHSA-rr9w-vmjp-9cg9", aliases=["CVE-2026-137940"]),
        today=dt.date(2027, 1, 7),
        pillow_dependents={"reportlab"},
        src_hits=[],
        reportlab_hits=[],
    )
    assert code2 == 0
    assert status2 == "PASS WITH TEMPORARY RISK EXCEPTION"


def test_clean_audit_returns_pass() -> None:
    mod = _load_policy_module()
    code, status, _ = mod.evaluate_policy(
        returncode=0,
        raw_stdout=_json_output([{"name": "httpx", "version": "0.28.1", "vulns": []}]),
        today=dt.date(2026, 12, 23),
        pillow_dependents={"reportlab"},
        src_hits=[],
        reportlab_hits=[],
    )
    assert code == 0
    assert status == "PASS"


@pytest.mark.parametrize(
    "payload",
    [
        _pillow_vuln_payload(vuln_id="CVE-2026-999999", aliases=[]),  # other CVE
        _pillow_vuln_payload(name="reportlab"),  # other package
        _pillow_vuln_payload(version="12.3.0"),  # other version
        _pillow_vuln_payload(version="13.1.0"),  # patched version should not hit exception
        _pillow_vuln_payload(fix_versions=["13.1.0"]),  # patch available -> fail & upgrade
        _json_output(  # multiple vulnerabilities
            [
                {
                    "name": "pillow",
                    "version": "13.0.0",
                    "vulns": [
                        {
                            "id": "CVE-2026-137940",
                            "aliases": ["GHSA-rr9w-vmjp-9cg9"],
                            "fix_versions": [],
                        },
                        {"id": "CVE-2026-000001", "aliases": [], "fix_versions": []},
                    ],
                }
            ]
        ),
        "{not valid json",  # invalid JSON
        json.dumps({"unexpected": []}),  # wrong schema
    ],
)
def test_policy_rejects_non_matching_and_malformed_results(payload: str) -> None:
    mod = _load_policy_module()
    code, status, _ = mod.evaluate_policy(
        returncode=1,
        raw_stdout=payload,
        today=dt.date(2026, 12, 23),
        pillow_dependents={"reportlab"},
        src_hits=[],
        reportlab_hits=[],
    )
    assert code == 1
    assert status == "FAIL"


def test_policy_rejects_tool_failure_and_expiry_and_graph_and_reachability() -> None:
    mod = _load_policy_module()
    valid = _pillow_vuln_payload()

    # Tool failures (exit code 2 or exit code 1 with zero parsed vulns)
    assert mod.evaluate_policy(returncode=2, raw_stdout=valid)[0] == 1
    # Vulnerability payload with an inconsistent successful exit code must fail.
    assert mod.evaluate_policy(returncode=0, raw_stdout=valid)[0] == 1
    assert mod.evaluate_policy(returncode=1, raw_stdout=_json_output([]))[0] == 1

    # Expired exception (day after 2027-01-07)
    code, status, msg = mod.evaluate_policy(
        returncode=1,
        raw_stdout=valid,
        today=dt.date(2027, 1, 8),
        pillow_dependents={"reportlab"},
        src_hits=[],
        reportlab_hits=[],
    )
    assert code == 1 and status == "FAIL" and "kedaluwarsa" in msg.lower()

    # Dependency graph change (unexpected extra parent)
    code, status, msg = mod.evaluate_policy(
        returncode=1,
        raw_stdout=valid,
        today=dt.date(2026, 12, 23),
        pillow_dependents={"reportlab", "other-pkg"},
        src_hits=[],
        reportlab_hits=[],
    )
    assert code == 1 and status == "FAIL" and "grafik" in msg.lower()

    # Reachability regression in ANTXS source or reportlab
    assert (
        mod.evaluate_policy(
            returncode=1,
            raw_stdout=valid,
            today=dt.date(2026, 12, 23),
            pillow_dependents={"reportlab"},
            src_hits=["bad.py:1: from PIL import ImageMath"],
            reportlab_hits=[],
        )[0]
        == 1
    )
    assert (
        mod.evaluate_policy(
            returncode=1,
            raw_stdout=valid,
            today=dt.date(2026, 12, 23),
            pillow_dependents={"reportlab"},
            src_hits=[],
            reportlab_hits=["utils.py:10: ImageMath.eval(...)"],
        )[0]
        == 1
    )


def test_imagemath_reachability_guard_and_pdf_runtime(tmp_path: pathlib.Path) -> None:
    mod = _load_policy_module()
    assert mod.scan_source_for_imagemath(_REPO_ROOT / "src" / "antxs") == []
    assert mod.scan_reportlab_for_imagemath() == []

    # Guard must detect ImageMath / _imagingmath / dynamic import if introduced later
    fake_src = tmp_path / "src"
    fake_src.mkdir()
    (fake_src / "unsafe.py").write_text("from PIL import ImageMath\n", encoding="utf-8")
    assert len(mod.scan_source_for_imagemath(fake_src)) >= 1

    # PDF generation regression test confirming ImageMath/_imagingmath never load at runtime
    finding = create_finding(
        title="Sample <b>Finding</b> & Check",
        affected_asset="demo",
        location="app.py:1",
        discovery_tool="test",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        evidence="safe",
        description="desc",
        impact="imp",
        remediation="rem",
        cwe_ids=["CWE-79"],
    )
    scan = ScanRecord(
        scan_id="scan-20261223-000001-abcdef",
        target="demo",
        normalized_target="demo",
        target_type=TargetType.LOCAL_PATH,
        profile=ScanProfile.QUICK,
        status=ScanStatus.COMPLETED,
        started_at=datetime.now(UTC),
        finished_at=datetime.now(UTC),
        duration_seconds=0.1,
        antxs_version="1.1.0",
        severity_counts={"LOW": 1},
        total_findings=1,
        findings=[finding],
    )
    pdf_path = tmp_path / "report.pdf"
    generate_pdf_report(scan, pdf_path)
    assert pdf_path.is_file() and pdf_path.stat().st_size > 1000
    loaded = [m.lower() for m in sys.modules]
    assert not any("imagemath" in m or "_imagingmath" in m for m in loaded)
