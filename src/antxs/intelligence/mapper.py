"""Maps findings to official OWASP/ASVS/API categories without fabricating CVE/CVSS."""

from __future__ import annotations

from antxs.core.models import Finding
from antxs.intelligence.catalog import (
    CWE_TO_STANDARDS,
    OWASP_API_2023,
    OWASP_ASVS_5_CHAPTERS,
    OWASP_TOP10_2025,
)


def enrich_finding_standards(finding: Finding) -> Finding:
    """Attach verified OWASP Top 10:2025, ASVS 5.0.0, and API Top 10:2023 labels from CWE IDs."""
    top10 = set(finding.owasp_top10)
    asvs = set(finding.owasp_asvs)
    api = set(finding.owasp_api)

    for cwe in finding.cwe_ids:
        norm_cwe = cwe.upper()
        if not norm_cwe.startswith("CWE-"):
            continue
        mapping = CWE_TO_STANDARDS.get(norm_cwe)
        if not mapping:
            continue
        for code in mapping["top10"]:
            label = OWASP_TOP10_2025.get(code)
            if label:
                top10.add(f"{code} - {label}")
        for chap in mapping["asvs"]:
            label = OWASP_ASVS_5_CHAPTERS.get(chap)
            if label:
                asvs.add(f"{chap} - {label}")
        for code in mapping["api"]:
            label = OWASP_API_2023.get(code)
            if label:
                api.add(f"{code} - {label}")

    finding.owasp_top10 = sorted(top10)
    finding.owasp_asvs = sorted(asvs)
    finding.owasp_api = sorted(api)
    return finding
