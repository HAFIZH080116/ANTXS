"""Integration tests for full orchestrator pipeline and all 4 report formats."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from antxs.adapters.registry import ToolRegistry
from antxs.core.exceptions import AuthorizationRequiredError
from antxs.core.models import ScanConfig, ScanProfile, ScanStatus
from antxs.core.orchestrator import ScanOrchestrator
from antxs.database.manager import DatabaseManager
from antxs.reporting.generator import ReportGenerator


def test_end_to_end_local_code_scan_and_all_reports(tmp_path: Path) -> None:
    sample_dir = tmp_path / "project"
    sample_dir.mkdir()
    (sample_dir / "app.py").write_text(
        "import os\ndef bad(cmd):\n    return eval(cmd)\n# <script>alert(1)</script>\n",
        encoding="utf-8",
    )
    (sample_dir / ".env").write_text("SECRET=hidden_value_12345\n", encoding="utf-8")

    db = DatabaseManager(tmp_path / "data" / "antxs.db")
    reporter = ReportGenerator(tmp_path / "reports")
    orch = ScanOrchestrator(registry=ToolRegistry(load_defaults=False), db=db, reporter=reporter)

    cfg = ScanConfig(
        target=str(sample_dir),
        profile=ScanProfile.QUICK,
        offline=True,
        report_formats=["html", "json", "sarif", "pdf"],
    )
    rec = orch.run_scan(cfg)
    assert rec.status == ScanStatus.COMPLETED
    assert rec.total_findings >= 1
    assert set(rec.report_paths.keys()) == {"html", "json", "sarif", "pdf"}

    # HTML report exists, offline CSP set, XSS/secret absent
    html_text = Path(rec.report_paths["html"]).read_text(encoding="utf-8")
    assert "Content-Security-Policy" in html_text
    assert "<script>alert(1)</script>" not in html_text
    assert "hidden_value_12345" not in html_text

    # JSON valid
    j = json.loads(Path(rec.report_paths["json"]).read_text(encoding="utf-8"))
    assert j["schema_version"] == "1.0"
    assert j["scan"]["total_findings"] == rec.total_findings

    # SARIF 2.1.0 valid
    sarif = json.loads(Path(rec.report_paths["sarif"]).read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == rec.total_findings

    # PDF generated cleanly
    pdf_bytes = Path(rec.report_paths["pdf"]).read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")


def test_deep_scan_requires_explicit_authorization(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "antxs.db")
    reporter = ReportGenerator(tmp_path / "reports")
    orch = ScanOrchestrator(registry=ToolRegistry(load_defaults=False), db=db, reporter=reporter)
    with pytest.raises(AuthorizationRequiredError):
        orch.run_scan(ScanConfig(target=str(tmp_path), profile=ScanProfile.DEEP, offline=True))


def test_scan_cancellation_persists_cancelled_status(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "antxs.db")
    reporter = ReportGenerator(tmp_path / "reports")
    orch = ScanOrchestrator(registry=ToolRegistry(load_defaults=False), db=db, reporter=reporter)
    event = threading.Event()
    event.set()
    rec = orch.run_scan(
        ScanConfig(target=str(tmp_path), profile=ScanProfile.QUICK, offline=True),
        cancel_event=event,
    )
    assert rec.status == ScanStatus.CANCELLED
    assert db.get_scan(rec.scan_id) is not None
