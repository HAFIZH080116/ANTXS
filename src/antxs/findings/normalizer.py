"""Creates normalized Finding objects with stable fingerprints and automatic redaction."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from antxs.core.models import Confidence, Finding, Severity, VerificationStatus
from antxs.intelligence.mapper import enrich_finding_standards
from antxs.security.redaction import redact_mapping, redact_text

_CWE_RE = re.compile(r"^CWE-\d+$", re.IGNORECASE)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def compute_fingerprint(
    *,
    title: str,
    affected_asset: str,
    location: str,
    cwe_ids: list[str] | None = None,
    cve_ids: list[str] | None = None,
) -> str:
    """Create a deterministic SHA-256 fingerprint for deduplication across tools."""
    key_parts = [
        title.strip().lower(),
        affected_asset.strip().lower(),
        location.strip().lower(),
        ",".join(sorted(c.upper() for c in (cwe_ids or []))),
        ",".join(sorted(c.upper() for c in (cve_ids or []))),
    ]
    raw = "|".join(key_parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:24]


def create_finding(
    *,
    title: str,
    affected_asset: str,
    location: str,
    discovery_tool: str,
    severity: Severity,
    description: str,
    impact: str,
    remediation: str,
    category: str = "general",
    context: str | None = None,
    detection_method: str = "heuristic",
    confidence: Confidence = Confidence.MEDIUM,
    evidence: str = "",
    cve_ids: list[str] | None = None,
    cwe_ids: list[str] | None = None,
    cvss_score: float | None = None,
    cvss_source: str | None = None,
    epss_score: float | None = None,
    kev_listed: bool = False,
    owasp_top10: list[str] | None = None,
    owasp_asvs: list[str] | None = None,
    owasp_api: list[str] | None = None,
    mitre_attack: list[str] | None = None,
    references: list[str] | None = None,
    verification_status: VerificationStatus | None = None,
    raw_metadata: dict[str, Any] | None = None,
) -> Finding:
    """Build a strictly normalized, redacted, standards-mapped Finding."""
    valid_cves = sorted({c.upper() for c in (cve_ids or []) if _CVE_RE.match(c.strip())})
    valid_cwes = sorted({c.upper() for c in (cwe_ids or []) if _CWE_RE.match(c.strip())})

    # Validate CVSS range strictly; never invent values
    clean_cvss: float | None = None
    if cvss_score is not None and 0.0 <= float(cvss_score) <= 10.0:
        clean_cvss = round(float(cvss_score), 1)
    clean_epss: float | None = None
    if epss_score is not None and 0.0 <= float(epss_score) <= 1.0:
        clean_epss = round(float(epss_score), 4)

    fingerprint = compute_fingerprint(
        title=title,
        affected_asset=affected_asset,
        location=location,
        cwe_ids=valid_cwes,
        cve_ids=valid_cves,
    )
    finding_id = f"ANTXS-{fingerprint[:12].upper()}"

    if verification_status is None:
        verification_status = (
            VerificationStatus.INFORMATIONAL
            if severity == Severity.INFORMATIONAL
            else VerificationStatus.SUSPECTED
        )

    finding = Finding(
        finding_id=finding_id,
        fingerprint=fingerprint,
        title=redact_text(title.strip(), max_length=240),
        category=category.strip().lower() or "general",
        context=redact_text(context.strip(), max_length=120) if context else None,
        detection_method=detection_method.strip() or "heuristic",
        affected_asset=redact_text(affected_asset.strip(), max_length=256),
        location=redact_text(location.strip(), max_length=512),
        discovery_tool=discovery_tool.strip(),
        discovery_tools=[discovery_tool.strip()],
        severity=severity,
        confidence=confidence,
        evidence=redact_text(evidence, max_length=3000),
        description=redact_text(description.strip(), max_length=2000),
        impact=redact_text(impact.strip(), max_length=1500),
        remediation=redact_text(remediation.strip(), max_length=2000),
        cve_ids=valid_cves,
        cwe_ids=valid_cwes,
        cvss_score=clean_cvss,
        cvss_source=cvss_source if clean_cvss is not None else None,
        epss_score=clean_epss,
        kev_listed=kev_listed,
        owasp_top10=list(owasp_top10 or []),
        owasp_asvs=list(owasp_asvs or []),
        owasp_api=list(owasp_api or []),
        mitre_attack=list(mitre_attack or []),
        references=list(dict.fromkeys(references or [])),
        verification_status=verification_status,
        raw_metadata=redact_mapping(raw_metadata or {}),
    )
    return enrich_finding_standards(finding)


def map_severity_string(raw: str | None) -> Severity:
    """Safely normalize tool-specific severity strings."""
    if not raw:
        return Severity.INFORMATIONAL
    val = raw.strip().upper()
    if val in {"CRITICAL", "CRIT", "URGENT", "4"}:
        return Severity.CRITICAL
    if val in {"HIGH", "ERROR", "SEVERE", "3"}:
        return Severity.HIGH
    if val in {"MEDIUM", "MODERATE", "WARNING", "WARN", "2"}:
        return Severity.MEDIUM
    if val in {"LOW", "MINOR", "1"}:
        return Severity.LOW
    return Severity.INFORMATIONAL
