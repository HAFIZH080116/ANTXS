"""Deterministic risk prioritization engine (0.0 - 10.0)."""

from __future__ import annotations

from antxs.core.models import Confidence, Finding, Severity

_SEVERITY_BASE: dict[Severity, float] = {
    Severity.CRITICAL: 9.0,
    Severity.HIGH: 7.2,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.5,
    Severity.INFORMATIONAL: 0.5,
}

_CONFIDENCE_MULT: dict[Confidence, float] = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.9,
    Confidence.LOW: 0.75,
}


def calculate_risk_score(
    finding: Finding,
    *,
    external_exposure: bool = True,
    asset_importance: float = 1.0,
) -> float:
    """Compute a transparent local priority score (not a fabricated CVSS score)."""
    base = (
        finding.cvss_score if finding.cvss_score is not None else _SEVERITY_BASE[finding.severity]
    )
    clamped_importance = min(1.5, max(0.5, asset_importance))
    score = base * _CONFIDENCE_MULT[finding.confidence] * clamped_importance

    if finding.kev_listed:
        score = min(10.0, score + 1.0)
    if finding.epss_score is not None and finding.epss_score >= 0.5:
        score = min(10.0, score + 0.5)
    if len(finding.discovery_tools) >= 2:
        score = min(10.0, score + 0.3)
    if finding.correlation_group_id is not None and finding.severity != Severity.INFORMATIONAL:
        score = min(10.0, score + 0.4)
    if not external_exposure and finding.severity != Severity.INFORMATIONAL:
        score = max(0.5, score - 0.5)

    return round(min(10.0, max(0.0, score)), 2)


def prioritize_findings(
    findings: list[Finding],
    *,
    external_exposure: bool = True,
    asset_importance: float = 1.0,
) -> list[Finding]:
    """Assign risk scores and sort findings highest-risk first."""
    for f in findings:
        f.risk_score = calculate_risk_score(
            f,
            external_exposure=external_exposure,
            asset_importance=asset_importance,
        )
    return sorted(
        findings,
        key=lambda f: (f.risk_score, f.severity.rank, len(f.discovery_tools), f.title),
        reverse=True,
    )
