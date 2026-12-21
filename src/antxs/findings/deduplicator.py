"""Duplicate detection and cross-tool finding correlation."""

from __future__ import annotations

from antxs.core.models import Confidence, Finding, VerificationStatus


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Merge duplicate findings sharing the same fingerprint or CVE+location key.

    Note: A single scanner reporting an alert never automatically marks it CONFIRMED.
    Corroboration across distinct tools increases confidence only.
    """
    merged: dict[str, Finding] = {}
    for item in findings:
        key = item.fingerprint
        if key not in merged:
            copy = item.model_copy(deep=True)
            if copy.discovery_tool not in copy.discovery_tools:
                copy.discovery_tools.append(copy.discovery_tool)
            merged[key] = copy
            continue

        existing = merged[key]
        # Merge tool attribution
        for tool in item.discovery_tools or [item.discovery_tool]:
            if tool not in existing.discovery_tools:
                existing.discovery_tools.append(tool)
        if item.discovery_tool not in existing.discovery_tools:
            existing.discovery_tools.append(item.discovery_tool)

        # Keep higher severity if conflicting
        if item.severity.rank > existing.severity.rank:
            existing.severity = item.severity

        # Corroboration by >= 2 distinct tools increases confidence (never forces CONFIRMED)
        if len(existing.discovery_tools) >= 2 and existing.confidence == Confidence.LOW:
            existing.confidence = Confidence.MEDIUM
        elif len(existing.discovery_tools) >= 2 and existing.confidence == Confidence.MEDIUM:
            existing.confidence = Confidence.HIGH

        # Merge references, CVEs, CWEs, OWASP tags
        existing.cve_ids = sorted(set(existing.cve_ids) | set(item.cve_ids))
        existing.cwe_ids = sorted(set(existing.cwe_ids) | set(item.cwe_ids))
        existing.owasp_top10 = sorted(set(existing.owasp_top10) | set(item.owasp_top10))
        existing.owasp_asvs = sorted(set(existing.owasp_asvs) | set(item.owasp_asvs))
        existing.owasp_api = sorted(set(existing.owasp_api) | set(item.owasp_api))
        existing.references = list(dict.fromkeys(existing.references + item.references))

        # Prefer supplied CVSS/EPSS if existing lacked it
        if existing.cvss_score is None and item.cvss_score is not None:
            existing.cvss_score = item.cvss_score
            existing.cvss_source = item.cvss_source
        if existing.epss_score is None and item.epss_score is not None:
            existing.epss_score = item.epss_score
        if item.kev_listed:
            existing.kev_listed = True

        # Append distinct evidence cleanly
        if item.evidence and item.evidence not in existing.evidence:
            combined = f"{existing.evidence}\n---\n[{item.discovery_tool}]\n{item.evidence}".strip()
            existing.evidence = combined[:3000]

        # Preserve more specific category / context / detection method
        if existing.category == "general" and item.category != "general":
            existing.category = item.category
        if existing.context is None and item.context is not None:
            existing.context = item.context
        if existing.detection_method == "heuristic" and item.detection_method != "heuristic":
            existing.detection_method = item.detection_method

        # Preserve explicit non-default verification status if present
        if (
            existing.verification_status
            in {
                VerificationStatus.SUSPECTED,
                VerificationStatus.POTENTIAL,
                VerificationStatus.NOT_VERIFIED,
            }
            and item.verification_status == VerificationStatus.CONFIRMED
        ):
            existing.verification_status = item.verification_status

    return list(merged.values())
