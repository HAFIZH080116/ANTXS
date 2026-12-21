"""Unit tests for SQLite DatabaseManager, YAML ConfigurationManager, and UpdateManager."""

from __future__ import annotations

import hashlib
import stat
from pathlib import Path

from antxs.config.manager import ANTXSConfig, ConfigurationManager
from antxs.core.models import (
    ScanProfile,
    ScanRecord,
    ScanStatus,
    Severity,
    TargetType,
    VerificationStatus,
    utc_now,
)
from antxs.database.manager import DatabaseManager
from antxs.findings.normalizer import create_finding
from antxs.updates.manager import UpdateManager, verify_sha256


def test_config_enforces_no_telemetry_and_private_perms(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.yaml"
    cm = ConfigurationManager(config_path=cfg_path)
    cfg = ANTXSConfig(
        data_dir=str(tmp_path / "data"),
        report_dir=str(tmp_path / "reports"),
        telemetry_enabled=True,
    )
    cm.save(cfg)
    mode = stat.S_IMODE(cfg_path.stat().st_mode)
    assert (mode & 0o077) == 0
    reloaded = ConfigurationManager(config_path=cfg_path).config
    assert reloaded.telemetry_enabled is False


def test_database_crud_and_review_tracking(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "antxs.db")
    f = create_finding(
        title="Test Finding",
        affected_asset="demo",
        location="demo.py:1",
        discovery_tool="antxs-code-engine",
        severity=Severity.HIGH,
        description="desc",
        impact="impact",
        remediation="fix",
    )
    f.scan_id = "scan-20261222-010203-abcdef"
    rec = ScanRecord(
        scan_id=f.scan_id,
        target="demo",
        normalized_target="demo",
        target_type=TargetType.LOCAL_PATH,
        profile=ScanProfile.QUICK,
        status=ScanStatus.COMPLETED,
        started_at=utc_now(),
        finished_at=utc_now(),
        antxs_version="1.0.0",
        severity_counts={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0},
        total_findings=1,
        findings=[f],
    )
    db.save_scan(rec)
    assert (stat.S_IMODE(db.db_path.stat().st_mode) & 0o077) == 0
    loaded = db.get_latest_scan()
    assert loaded is not None and loaded.total_findings == 1
    assert db.update_finding_review(f.finding_id, VerificationStatus.REMEDIATED, "Patched")
    updated = db.get_finding(f.finding_id)
    assert updated is not None and updated.verification_status == VerificationStatus.REMEDIATED
    stats = db.get_summary_stats()
    assert stats["open_severity_counts"]["HIGH"] == 0
    assert db.delete_scan(rec.scan_id) is True
    assert db.get_scan(rec.scan_id) is None


def test_update_sha256_and_history(tmp_path: Path) -> None:
    artifact = tmp_path / "release.bin"
    payload = b"antxs-verified-content"
    artifact.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    assert verify_sha256(artifact, digest) is True
    assert verify_sha256(artifact, "0" * 64) is False

    db = DatabaseManager(tmp_path / "antxs.db")
    mgr = UpdateManager(db)
    items = mgr.check_updates([], offline=True)
    assert any(i.component == "antxs" for i in items)
    assert len(mgr.get_history()) == 1
