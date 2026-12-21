"""Unit tests for finding normalization, OWASP mapping, deduplication, and risk scoring."""

from __future__ import annotations

from antxs.core.models import Confidence, Severity, VerificationStatus
from antxs.findings.deduplicator import deduplicate_findings
from antxs.findings.normalizer import create_finding
from antxs.findings.risk import prioritize_findings


def test_standards_mapping_and_no_fabricated_cvss() -> None:
    f = create_finding(
        title="Missing Content-Security-Policy (CSP) Header",
        affected_asset="example.com",
        location="https://example.com/",
        discovery_tool="antxs-web-passive",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        description="CSP header missing.",
        impact="Higher XSS exposure.",
        remediation="Add CSP header.",
        cwe_ids=["CWE-693", "CWE-79"],
    )
    assert f.cvss_score is None
    assert f.cvss_source is None
    assert f.cve_ids == []
    assert any("A02:2025" in item for item in f.owasp_top10)
    assert any("A05:2025" in item for item in f.owasp_top10)
    assert any(item.startswith("V3 -") for item in f.owasp_asvs)
    assert f.verification_status == VerificationStatus.SUSPECTED


def test_deduplication_corroborates_confidence_without_auto_confirm() -> None:
    f1 = create_finding(
        title="Missing HSTS Header",
        affected_asset="example.com",
        location="https://example.com/",
        discovery_tool="tool-a",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        description="No HSTS.",
        impact="Downgrade risk.",
        remediation="Enable HSTS.",
        cwe_ids=["CWE-319"],
    )
    f2 = create_finding(
        title="Missing HSTS Header",
        affected_asset="example.com",
        location="https://example.com/",
        discovery_tool="tool-b",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        description="No HSTS.",
        impact="Downgrade risk.",
        remediation="Enable HSTS.",
        cwe_ids=["CWE-319"],
    )
    merged = deduplicate_findings([f1, f2])
    assert len(merged) == 1
    assert set(merged[0].discovery_tools) == {"tool-a", "tool-b"}
    assert merged[0].confidence == Confidence.HIGH
    # Must NOT auto-mark CONFIRMED just because tools reported it
    assert merged[0].verification_status == VerificationStatus.SUSPECTED


def test_risk_prioritization_orders_highest_first() -> None:
    low = create_finding(
        title="Low Issue",
        affected_asset="a",
        location="/a",
        discovery_tool="t",
        severity=Severity.LOW,
        description="d",
        impact="i",
        remediation="r",
    )
    crit = create_finding(
        title="Critical Issue",
        affected_asset="a",
        location="/b",
        discovery_tool="t",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        description="d",
        impact="i",
        remediation="r",
        kev_listed=True,
    )
    ordered = prioritize_findings([low, crit], external_exposure=True)
    assert ordered[0].title == "Critical Issue"
    assert ordered[0].risk_score > ordered[1].risk_score
