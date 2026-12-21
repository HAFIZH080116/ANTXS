"""Structured JSON report generator (schema v1.0, strictly local)."""

from __future__ import annotations

import json
from pathlib import Path

from antxs.core.models import ScanRecord
from antxs.intelligence.catalog import INTELLIGENCE_SOURCES, INTELLIGENCE_VERSION
from antxs.security.permissions import secure_file_permissions


def generate_json_report(scan: ScanRecord, output_path: Path) -> Path:
    """Write a complete machine-readable JSON report locally with 0600 permissions."""
    payload = {
        "schema_version": "1.0",
        "generator": f"ANTXS {scan.antxs_version}",
        "intelligence_version": INTELLIGENCE_VERSION,
        "intelligence_sources": INTELLIGENCE_SOURCES,
        "methodology": (
            "Asesmen keamanan defensif local-first dengan pembatasan scope ketat, "
            "eksekusi subprocess terstruktur (shell=False), redaksi bukti otomatis, "
            "dan normalisasi temuan lintas alat."
        ),
        "scan": scan.model_dump(mode="json"),
    }
    output_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    secure_file_permissions(output_path)
    return output_path
