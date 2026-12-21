"""SARIF 2.1.0 report generator for local CI/security review interoperability."""

from __future__ import annotations

import json
from pathlib import Path

from antxs.core.models import ScanRecord, Severity
from antxs.security.permissions import secure_file_permissions

_SEV_TO_SARIF = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFORMATIONAL: "note",
}


def generate_sarif_report(scan: ScanRecord, output_path: Path) -> Path:
    """Export findings as a valid SARIF 2.1.0 document locally."""
    rules_map: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for f in scan.findings:
        rule_id = f.cwe_ids[0] if f.cwe_ids else f.finding_id
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f.title[:120],
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "properties": {
                    "owasp_top10": f.owasp_top10,
                    "owasp_asvs": f.owasp_asvs,
                    "owasp_api": f.owasp_api,
                    "severity": f.severity.value,
                },
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": _SEV_TO_SARIF[f.severity],
                "message": {"text": f"{f.title} — {f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location},
                        }
                    }
                ],
                "fingerprints": {"antxs/v1": f.fingerprint},
                "properties": {
                    "finding_id": f.finding_id,
                    "category": f.category,
                    "context": f.context,
                    "detection_method": f.detection_method,
                    "correlation_group_id": f.correlation_group_id,
                    "discovery_tools": f.discovery_tools,
                    "confidence": f.confidence.value,
                    "risk_score": f.risk_score,
                    "verification_status": f.verification_status.value,
                    "evidence": f.evidence,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ANTXS",
                        "version": scan.antxs_version,
                        "informationUri": "https://localhost/antxs",
                        "rules": list(rules_map.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": scan.status.value in {"completed", "partial"},
                        "startTimeUtc": scan.started_at.isoformat(),
                    }
                ],
                "results": results,
            }
        ],
    }
    output_path.write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    secure_file_permissions(output_path)
    return output_path
