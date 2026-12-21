"""Contextual vulnerability correlation engine linking related findings into risk chains.

Note: Correlation identifies compounding risk relationships only. It NEVER proves
that a vulnerability chain is exploitable and never fabricates CVSS scores.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from antxs.core.models import Finding


@dataclass(frozen=True)
class _CorrelationRule:
    rule_id: str
    title: str
    combined_risk: str
    explanation: str
    required_groups: tuple[tuple[str, ...], tuple[str, ...]]


_RULES: tuple[_CorrelationRule, ...] = (
    _CorrelationRule(
        rule_id="xss_cookie_exposure",
        title="Indikator XSS + Cookie Tanpa HttpOnly",
        combined_risk="ELEVATED",
        explanation=(
            "Indikator risiko XSS muncul bersamaan dengan cookie tanpa atribut HttpOnly. "
            "Bila XSS benar-benar dapat dieksekusi, cookie sesi menjadi lebih mudah diakses skrip."
        ),
        required_groups=(("xss", "cwe-79"), ("httponly", "cookie")),
    ),
    _CorrelationRule(
        rule_id="api_auth_exposure",
        title="Celah Autentikasi API + Eksposur Endpoint/Data Sensitif",
        combined_risk="HIGH",
        explanation=(
            "Ketiadaan atau inkonsistensi autentikasi API berpadu dengan endpoint admin/mutating "
            "atau skema respons yang mencantumkan properti sensitif."
        ),
        required_groups=(
            (
                "unauthenticated mutating",
                "no authentication schemes",
                "inconsistent authentication",
            ),
            ("administrative/internal", "excessive response schema", "sensitive parameter"),
        ),
    ),
    _CorrelationRule(
        rule_id="csrf_samesite_chain",
        title="Risiko CSRF Form/Konfigurasi + SameSite Lemah",
        combined_risk="ELEVATED",
        explanation=(
            "Form POST tanpa indikator token anti-CSRF atau konfigurasi CSRF nonaktif muncul bersama "
            "cookie tanpa perlindungan SameSite yang memadai."
        ),
        required_groups=(("anti-csrf", "csrf protection"), ("samesite",)),
    ),
    _CorrelationRule(
        rule_id="auth_session_weakness",
        title="Kelemahan Autentikasi/JWT + Konfigurasi Sesi Lemah",
        combined_risk="HIGH",
        explanation=(
            "Kelemahan konfigurasi autentikasi atau JWT muncul bersamaan dengan pengaturan cookie/sesi "
            "yang lemah (Secure/HttpOnly/rotasi/kedaluwarsa)."
        ),
        required_groups=(
            ("jwt", "password hashing", "signature verification", "auth"),
            ("session", "secure attribute"),
        ),
    ),
    _CorrelationRule(
        rule_id="ssrf_metadata_risk",
        title="Indikator Outbound URL Dinamis (SSRF) + Referensi Metadata Cloud",
        combined_risk="HIGH",
        explanation=(
            "Kode memuat panggilan HTTP server-side dinamis bersamaan dengan referensi alamat metadata "
            "cloud atau indikasi ketiadaan allowlist."
        ),
        required_groups=(("ssrf", "outbound request"), ("metadata",)),
    ),
    _CorrelationRule(
        rule_id="injection_error_disclosure",
        title="Indikator Injeksi + Pengungkapan Error Backend",
        combined_risk="ELEVATED",
        explanation=(
            "Pola query/injeksi muncul bersamaan dengan respons error database/template verbose "
            "yang mempercepat pemetaan backend oleh pihak tidak berwenang."
        ),
        required_groups=(
            ("sql injection", "sql query", "ssti"),
            ("error disclosure", "traceback", "sql error"),
        ),
    ),
)

_DISCLAIMER = "Korelasi menunjukkan hubungan risiko kontekstual antar-temuan dan BUKAN bukti eksploitasi otomatis."


def _matches_any(finding: Finding, needles: tuple[str, ...]) -> bool:
    haystack = " ".join(
        [
            finding.category.lower(),
            (finding.context or "").lower(),
            finding.title.lower(),
            " ".join(c.lower() for c in finding.cwe_ids),
        ]
    )
    return any(n in haystack for n in needles)


def correlate_findings(findings: list[Finding]) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Group related findings into transparent risk chains without altering raw evidence."""
    groups: list[dict[str, Any]] = []
    if len(findings) < 2:
        return findings, groups

    group_counter = 1
    for rule in _RULES:
        left_hits = [f for f in findings if _matches_any(f, rule.required_groups[0])]
        right_hits = [f for f in findings if _matches_any(f, rule.required_groups[1])]
        if not left_hits or not right_hits:
            continue

        involved = list({f.finding_id: f for f in (left_hits + right_hits)}.values())
        if len(involved) < 2:
            continue

        group_id = f"CORR-{group_counter:03d}"
        group_counter += 1
        categories = sorted({f.category for f in involved})
        for finding in involved:
            if finding.correlation_group_id is None:
                finding.correlation_group_id = group_id
                finding.correlation_note = f"{rule.title}. {_DISCLAIMER}"
            elif rule.title not in (finding.correlation_note or ""):
                finding.correlation_note = f"{finding.correlation_note} | {rule.title}"

        groups.append(
            {
                "group_id": group_id,
                "rule_id": rule.rule_id,
                "title": rule.title,
                "combined_risk": rule.combined_risk,
                "categories": categories,
                "finding_ids": [f.finding_id for f in involved],
                "finding_count": len(involved),
                "explanation": f"{rule.explanation} {_DISCLAIMER}",
            }
        )

    return findings, groups
