"""SQLite persistence layer for scans, findings, review status, and update history."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from antxs.core.exceptions import DatabaseError
from antxs.core.models import (
    Confidence,
    Finding,
    ScanProfile,
    ScanRecord,
    ScanStatus,
    Severity,
    TargetType,
    UpdateHistoryEntry,
    VerificationStatus,
)
from antxs.security.permissions import (
    ensure_private_dir,
    secure_file_permissions,
    secure_sqlite_files,
)

SCHEMA_VERSION = 2

_SCANS_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("category_counts_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("correlation_groups_json", "TEXT NOT NULL DEFAULT '[]'"),
)

_FINDINGS_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("category", "TEXT NOT NULL DEFAULT 'general'"),
    ("context", "TEXT"),
    ("detection_method", "TEXT NOT NULL DEFAULT 'heuristic'"),
    ("correlation_group_id", "TEXT"),
    ("correlation_note", "TEXT"),
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    normalized_target TEXT NOT NULL,
    target_type TEXT NOT NULL,
    profile TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    duration_seconds REAL NOT NULL DEFAULT 0.0,
    antxs_version TEXT NOT NULL,
    scope_summary_json TEXT NOT NULL DEFAULT '{}',
    authorization_recorded INTEGER NOT NULL DEFAULT 0,
    authorization_reference TEXT,
    tools_executed_json TEXT NOT NULL DEFAULT '[]',
    tools_skipped_json TEXT NOT NULL DEFAULT '[]',
    severity_counts_json TEXT NOT NULL DEFAULT '{}',
    total_findings INTEGER NOT NULL DEFAULT 0,
    limitations_json TEXT NOT NULL DEFAULT '[]',
    errors_json TEXT NOT NULL DEFAULT '[]',
    report_paths_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    affected_asset TEXT NOT NULL,
    location TEXT NOT NULL,
    discovery_tool TEXT NOT NULL,
    discovery_tools_json TEXT NOT NULL DEFAULT '[]',
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL,
    impact TEXT NOT NULL,
    remediation TEXT NOT NULL,
    cve_ids_json TEXT NOT NULL DEFAULT '[]',
    cwe_ids_json TEXT NOT NULL DEFAULT '[]',
    cvss_score REAL,
    cvss_source TEXT,
    epss_score REAL,
    kev_listed INTEGER NOT NULL DEFAULT 0,
    owasp_top10_json TEXT NOT NULL DEFAULT '[]',
    owasp_asvs_json TEXT NOT NULL DEFAULT '[]',
    owasp_api_json TEXT NOT NULL DEFAULT '[]',
    mitre_attack_json TEXT NOT NULL DEFAULT '[]',
    references_json TEXT NOT NULL DEFAULT '[]',
    detected_at TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    risk_score REAL NOT NULL DEFAULT 0.0,
    review_note TEXT,
    raw_metadata_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at DESC);

CREATE TABLE IF NOT EXISTS update_history (
    entry_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    action TEXT NOT NULL,
    component TEXT NOT NULL,
    from_version TEXT,
    to_version TEXT,
    status TEXT NOT NULL,
    details TEXT
);
"""


class DatabaseManager:
    """Thread-safe local SQLite storage with parameterized queries and 0600 permissions."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path.resolve()
        ensure_private_dir(self.db_path.parent)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Kesalahan database SQLite: {exc}") from exc

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)
            self._apply_migrations(conn)
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?, ?)",
                ("schema_version", str(SCHEMA_VERSION)),
            )
        secure_sqlite_files(self.db_path)

    @staticmethod
    def _apply_migrations(conn: sqlite3.Connection) -> None:
        """Idempotently add v1.1.0 columns to existing v1.0.x SQLite databases."""
        scan_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(scans);").fetchall()}
        for col_name, col_def in _SCANS_MIGRATIONS:
            if col_name not in scan_cols:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {col_name} {col_def};")
        finding_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(findings);").fetchall()}
        for col_name, col_def in _FINDINGS_MIGRATIONS:
            if col_name not in finding_cols:
                conn.execute(f"ALTER TABLE findings ADD COLUMN {col_name} {col_def};")

    def check_integrity(self) -> tuple[bool, str]:
        """Run SQLite PRAGMA integrity_check and return (is_ok, message)."""
        try:
            with self._connect() as conn:
                row = conn.execute("PRAGMA integrity_check;").fetchone()
            msg = str(row[0]) if row else "unknown"
            return msg.lower() == "ok", msg
        except DatabaseError as exc:
            return False, exc.message

    def backup_to(self, dest_path: Path) -> Path:
        """Create a consistent local backup using SQLite's online backup API (0600 perms)."""
        target = dest_path.resolve()
        ensure_private_dir(target.parent)
        try:
            src_conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            dst_conn = sqlite3.connect(str(target), timeout=15.0)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()
        except sqlite3.Error as exc:
            raise DatabaseError(f"Gagal membuat backup database: {exc}") from exc
        secure_file_permissions(target)
        return target

    def save_scan(self, record: ScanRecord) -> None:
        """Insert or update a ScanRecord and its associated normalized findings."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (
                    scan_id, target, normalized_target, target_type, profile, status,
                    started_at, finished_at, duration_seconds, antxs_version,
                    scope_summary_json, authorization_recorded, authorization_reference,
                    tools_executed_json, tools_skipped_json, severity_counts_json,
                    category_counts_json, correlation_groups_json,
                    total_findings, limitations_json, errors_json, report_paths_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.scan_id,
                    record.target,
                    record.normalized_target,
                    record.target_type.value,
                    record.profile.value,
                    record.status.value,
                    record.started_at.isoformat(),
                    record.finished_at.isoformat() if record.finished_at else None,
                    record.duration_seconds,
                    record.antxs_version,
                    json.dumps(record.scope_summary, ensure_ascii=False),
                    1 if record.authorization_recorded else 0,
                    record.authorization_reference,
                    json.dumps(record.tools_executed, ensure_ascii=False),
                    json.dumps(record.tools_skipped, ensure_ascii=False),
                    json.dumps(record.severity_counts, ensure_ascii=False),
                    json.dumps(record.category_counts, ensure_ascii=False),
                    json.dumps(record.correlation_groups, ensure_ascii=False),
                    record.total_findings,
                    json.dumps(record.limitations, ensure_ascii=False),
                    json.dumps(record.errors, ensure_ascii=False),
                    json.dumps(record.report_paths, ensure_ascii=False),
                ),
            )
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (record.scan_id,))
            for f in record.findings:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO findings (
                        finding_id, scan_id, fingerprint, title, category, context,
                        detection_method, affected_asset, location,
                        discovery_tool, discovery_tools_json, severity, confidence, evidence,
                        description, impact, remediation, cve_ids_json, cwe_ids_json,
                        cvss_score, cvss_source, epss_score, kev_listed,
                        owasp_top10_json, owasp_asvs_json, owasp_api_json,
                        mitre_attack_json, references_json, detected_at,
                        verification_status, risk_score, correlation_group_id,
                        correlation_note, review_note, raw_metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f.finding_id,
                        record.scan_id,
                        f.fingerprint,
                        f.title,
                        f.category,
                        f.context,
                        f.detection_method,
                        f.affected_asset,
                        f.location,
                        f.discovery_tool,
                        json.dumps(f.discovery_tools, ensure_ascii=False),
                        f.severity.value,
                        f.confidence.value,
                        f.evidence,
                        f.description,
                        f.impact,
                        f.remediation,
                        json.dumps(f.cve_ids, ensure_ascii=False),
                        json.dumps(f.cwe_ids, ensure_ascii=False),
                        f.cvss_score,
                        f.cvss_source,
                        f.epss_score,
                        1 if f.kev_listed else 0,
                        json.dumps(f.owasp_top10, ensure_ascii=False),
                        json.dumps(f.owasp_asvs, ensure_ascii=False),
                        json.dumps(f.owasp_api, ensure_ascii=False),
                        json.dumps(f.mitre_attack, ensure_ascii=False),
                        json.dumps(f.references, ensure_ascii=False),
                        f.detected_at.isoformat(),
                        f.verification_status.value,
                        f.risk_score,
                        f.correlation_group_id,
                        f.correlation_note,
                        f.review_note,
                        json.dumps(f.raw_metadata, ensure_ascii=False),
                    ),
                )
        secure_sqlite_files(self.db_path)

    def update_report_paths(self, scan_id: str, report_paths: dict[str, str]) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE scans SET report_paths_json = ? WHERE scan_id = ?",
                (json.dumps(report_paths, ensure_ascii=False), scan_id),
            )
        secure_sqlite_files(self.db_path)

    def get_scan(self, scan_id: str, *, include_findings: bool = True) -> ScanRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
            if row is None:
                return None
            findings: list[Finding] = []
            if include_findings:
                f_rows = conn.execute(
                    "SELECT * FROM findings WHERE scan_id = ? ORDER BY risk_score DESC, finding_id ASC",
                    (scan_id,),
                ).fetchall()
                findings = [self._row_to_finding(r) for r in f_rows]
            return self._row_to_scan(row, findings)

    def get_latest_scan(self, *, include_findings: bool = True) -> ScanRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT scan_id FROM scans ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        return self.get_scan(str(row["scan_id"]), include_findings=include_findings)

    def list_scans(self, *, limit: int = 50) -> list[ScanRecord]:
        safe_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [self._row_to_scan(r, []) for r in rows]

    def delete_scan(self, scan_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
            return cur.rowcount > 0

    def get_finding(self, finding_id: str) -> Finding | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        if row is None:
            return None
        return self._row_to_finding(row)

    def update_finding_review(
        self, finding_id: str, status: VerificationStatus, note: str | None = None
    ) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE findings SET verification_status = ?, review_note = ? WHERE finding_id = ?",
                (status.value, note, finding_id),
            )
            return cur.rowcount > 0

    def get_summary_stats(self) -> dict[str, Any]:
        """Compute aggregate statistics for the local dashboard and status CLI."""
        with self._connect() as conn:
            total_scans = int(conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0])
            total_findings = int(conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0])
            sev_rows = conn.execute(
                "SELECT severity, COUNT(*) as cnt FROM findings "
                "WHERE verification_status NOT IN ('false_positive', 'remediated') "
                "GROUP BY severity"
            ).fetchall()
            status_rows = conn.execute(
                "SELECT verification_status, COUNT(*) as cnt FROM findings GROUP BY verification_status"
            ).fetchall()
        severity_counts = {s.value: 0 for s in Severity}
        for row in sev_rows:
            severity_counts[str(row["severity"])] = int(row["cnt"])
        review_counts = {str(r["verification_status"]): int(r["cnt"]) for r in status_rows}
        return {
            "total_scans": total_scans,
            "total_findings": total_findings,
            "open_severity_counts": severity_counts,
            "verification_counts": review_counts,
        }

    def record_update_event(self, entry: UpdateHistoryEntry) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO update_history (
                    entry_id, timestamp, action, component, from_version, to_version, status, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.entry_id,
                    entry.timestamp.isoformat(),
                    entry.action,
                    entry.component,
                    entry.from_version,
                    entry.to_version,
                    entry.status,
                    entry.details,
                ),
            )
        secure_sqlite_files(self.db_path)

    def list_update_history(self, *, limit: int = 50) -> list[UpdateHistoryEntry]:
        safe_limit = max(1, min(limit, 200))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM update_history ORDER BY timestamp DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [
            UpdateHistoryEntry(
                entry_id=str(r["entry_id"]),
                timestamp=datetime.fromisoformat(str(r["timestamp"])),
                action=str(r["action"]),
                component=str(r["component"]),
                from_version=r["from_version"],
                to_version=r["to_version"],
                status=str(r["status"]),
                details=r["details"],
            )
            for r in rows
        ]

    @staticmethod
    def _row_to_scan(row: sqlite3.Row, findings: list[Finding]) -> ScanRecord:
        return ScanRecord(
            scan_id=str(row["scan_id"]),
            target=str(row["target"]),
            normalized_target=str(row["normalized_target"]),
            target_type=TargetType(str(row["target_type"])),
            profile=ScanProfile(str(row["profile"])),
            status=ScanStatus(str(row["status"])),
            started_at=datetime.fromisoformat(str(row["started_at"])),
            finished_at=(
                datetime.fromisoformat(str(row["finished_at"])) if row["finished_at"] else None
            ),
            duration_seconds=float(row["duration_seconds"]),
            antxs_version=str(row["antxs_version"]),
            scope_summary=json.loads(str(row["scope_summary_json"])),
            authorization_recorded=bool(row["authorization_recorded"]),
            authorization_reference=row["authorization_reference"],
            tools_executed=json.loads(str(row["tools_executed_json"])),
            tools_skipped=json.loads(str(row["tools_skipped_json"])),
            severity_counts=json.loads(str(row["severity_counts_json"])),
            category_counts=json.loads(str(row["category_counts_json"])),
            correlation_groups=json.loads(str(row["correlation_groups_json"])),
            total_findings=int(row["total_findings"]),
            limitations=json.loads(str(row["limitations_json"])),
            errors=json.loads(str(row["errors_json"])),
            report_paths=json.loads(str(row["report_paths_json"])),
            findings=findings,
        )

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> Finding:
        return Finding(
            finding_id=str(row["finding_id"]),
            fingerprint=str(row["fingerprint"]),
            scan_id=str(row["scan_id"]),
            title=str(row["title"]),
            category=str(row["category"]),
            context=row["context"],
            detection_method=str(row["detection_method"]),
            affected_asset=str(row["affected_asset"]),
            location=str(row["location"]),
            discovery_tool=str(row["discovery_tool"]),
            discovery_tools=json.loads(str(row["discovery_tools_json"])),
            severity=Severity(str(row["severity"])),
            confidence=Confidence(str(row["confidence"])),
            evidence=str(row["evidence"]),
            description=str(row["description"]),
            impact=str(row["impact"]),
            remediation=str(row["remediation"]),
            cve_ids=json.loads(str(row["cve_ids_json"])),
            cwe_ids=json.loads(str(row["cwe_ids_json"])),
            cvss_score=float(row["cvss_score"]) if row["cvss_score"] is not None else None,
            cvss_source=row["cvss_source"],
            epss_score=float(row["epss_score"]) if row["epss_score"] is not None else None,
            kev_listed=bool(row["kev_listed"]),
            owasp_top10=json.loads(str(row["owasp_top10_json"])),
            owasp_asvs=json.loads(str(row["owasp_asvs_json"])),
            owasp_api=json.loads(str(row["owasp_api_json"])),
            mitre_attack=json.loads(str(row["mitre_attack_json"])),
            references=json.loads(str(row["references_json"])),
            detected_at=datetime.fromisoformat(str(row["detected_at"])),
            verification_status=VerificationStatus(str(row["verification_status"])),
            risk_score=float(row["risk_score"]),
            correlation_group_id=row["correlation_group_id"],
            correlation_note=row["correlation_note"],
            review_note=row["review_note"],
            raw_metadata=json.loads(str(row["raw_metadata_json"])),
        )
