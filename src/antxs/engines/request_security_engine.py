"""CSRF, CORS, Security Headers & Cache-Control Engine (passive HTTP + local config patterns)."""

from __future__ import annotations

import re
import threading
import time
from pathlib import Path

from antxs.core.models import (
    Confidence,
    Finding,
    Severity,
    TargetType,
    ToolExecutionResult,
    VerificationStatus,
)
from antxs.engines.base_engine import (
    DetectionEngine,
    EngineContext,
    HttpSnapshot,
    detect_language_tag,
    is_deadline_hit,
    iter_safe_source_files,
)
from antxs.engines.cookie_engine import parse_set_cookie
from antxs.findings.normalizer import create_finding
from antxs.security.redaction import redact_text

TOOL_NAME = "antxs-request-security-engine"

_POST_FORM_RE = re.compile(r"""(?is)<form\b([^>]*method\s*=\s*["']?post["']?[^>]*)>(.*?)</form>""")
_CSRF_FIELD_RE = re.compile(
    r"""(?i)(?:csrf|xsrf|_token|authenticity_token|__requestverificationtoken)"""
)
_MIN_HSTS_AGE = 15_768_000  # ~6 months

_STATIC_REQ_RULES: tuple[tuple[str, str, re.Pattern[str], Severity, str, str, list[str]], ...] = (
    (
        "CSRF Protection Explicitly Disabled in Code/Config",
        "csrf_disabled",
        re.compile(
            r"""(?i)(?:@csrf_exempt\b|WTF_CSRF_ENABLED\s*=\s*False|csrf\s*:\s*false|disable_csrf)"""
        ),
        Severity.MEDIUM,
        "Proteksi CSRF tampak dinonaktifkan pada route atau konfigurasi aplikasi.",
        "Aktifkan token anti-CSRF dan validasi header Origin/Referer untuk operasi pengubah state.",
        ["CWE-352"],
    ),
    (
        "Overly Permissive CORS Setting in Source Config",
        "cors_config_wildcard",
        re.compile(
            r"""(?i)(?:CORS_ALLOW_ALL_ORIGINS\s*=\s*True|origin\s*:\s*["']\*["']|Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["'])"""
        ),
        Severity.MEDIUM,
        "Konfigurasi sumber mengizinkan origin wildcard ('*') untuk CORS.",
        "Ganti wildcard dengan allowlist origin tepercaya secara eksplisit.",
        ["CWE-942"],
    ),
)


def _parse_csp_directives(csp: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


def analyze_request_security_snapshot(snapshot: HttpSnapshot, *, asset: str) -> list[Finding]:
    """Passively inspect CSRF tokens, CORS policy, CSP directives, HSTS strength, and cache-control."""
    findings: list[Finding] = []
    lower = {k.lower(): v for k, v in snapshot.headers.items()}
    url = snapshot.final_url
    body = snapshot.body[:120_000]
    parsed_cookies = [c for raw in snapshot.set_cookie_headers if (c := parse_set_cookie(raw))]
    has_session_cookie = any(c.is_session_like for c in parsed_cookies)

    # 1. HTML POST forms lacking CSRF hidden input indicator
    post_forms = _POST_FORM_RE.findall(body)
    forms_without_csrf = sum(1 for _attrs, inner in post_forms if not _CSRF_FIELD_RE.search(inner))
    if forms_without_csrf > 0:
        session_missing_samesite = any(
            c.is_session_like and (c.samesite is None or c.samesite.lower() == "none")
            for c in parsed_cookies
        )
        sev = Severity.MEDIUM if session_missing_samesite else Severity.LOW
        findings.append(
            create_finding(
                title=f"POST Form Missing Visible Anti-CSRF Token ({forms_without_csrf} form)",
                category="csrf_headers",
                context="html_post_form",
                detection_method="passive_http",
                affected_asset=asset,
                location=url,
                discovery_tool=TOOL_NAME,
                severity=sev,
                confidence=Confidence.MEDIUM,
                verification_status=VerificationStatus.POTENTIAL,
                evidence=(
                    f"{forms_without_csrf} dari {len(post_forms)} form POST tidak memiliki field "
                    "token anti-CSRF yang umum (csrf/xsrf/_token)."
                ),
                description=(
                    "Form pengubah state tidak menunjukkan hidden field anti-CSRF. "
                    "Perlindungan mungkin memakai header kustom/Fetch atau SameSite; verifikasi manual diperlukan."
                ),
                impact="Jika server tidak memvalidasi token CSRF atau Origin, aksi pengguna berisiko dipalsukan.",
                remediation="Sertakan token anti-CSRF unik per sesi/permintaan serta validasi Origin dan SameSite=Lax/Strict.",
                cwe_ids=["CWE-352"],
            )
        )

    # 2. CORS checks
    acao = lower.get("access-control-allow-origin", "").strip()
    acac = lower.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            create_finding(
                title="Permissive CORS Wildcard Combined With Credentials",
                category="csrf_headers",
                context="cors_header",
                detection_method="passive_http",
                affected_asset=asset,
                location=url,
                discovery_tool=TOOL_NAME,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                verification_status=VerificationStatus.POTENTIAL,
                evidence="Access-Control-Allow-Origin: * + Access-Control-Allow-Credentials: true",
                description="Kebijakan CORS menggabungkan wildcard dengan dukungan kredensial.",
                impact="Dapat membuka risiko pembacaan respons lintas origin apabila di-echo secara dinamis.",
                remediation="Gunakan allowlist origin eksplisit yang divalidasi secara ketat di server.",
                cwe_ids=["CWE-942"],
            )
        )
    elif acao and acao != "*" and acac == "true" and "origin" not in lower.get("vary", "").lower():
        findings.append(
            create_finding(
                title="Dynamic CORS Origin Header Missing 'Vary: Origin'",
                category="csrf_headers",
                context="cors_header",
                detection_method="passive_http",
                affected_asset=asset,
                location=url,
                discovery_tool=TOOL_NAME,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                verification_status=VerificationStatus.INFORMATIONAL,
                evidence=f"ACAO: {acao}; ACAC: true; Vary: {lower.get('vary', '<missing>')}",
                description="Respons CORS berkredensial tidak menyertakan header `Vary: Origin`.",
                impact="Risiko cache proxy menyajikan respons CORS untuk origin yang salah.",
                remediation="Tambahkan header `Vary: Origin` saat mengembalikan ACAO spesifik.",
                cwe_ids=["CWE-942"],
            )
        )

    # 3. CSP deeper directive inspection
    raw_csp = lower.get("content-security-policy", "")
    if raw_csp:
        directives = _parse_csp_directives(raw_csp)
        script_src = directives.get("script-src", directives.get("default-src", []))
        weak_notes: list[str] = []
        if "*" in script_src:
            weak_notes.append("wildcard '*'")
        if "data:" in script_src:
            weak_notes.append("'data:' scheme")
        if "object-src" not in directives and "default-src" not in directives:
            weak_notes.append("missing object-src/default-src")
        if "frame-ancestors" not in directives and "x-frame-options" not in lower:
            weak_notes.append("missing frame-ancestors")
        if weak_notes:
            findings.append(
                create_finding(
                    title="CSP Directives Can Be Strengthened",
                    category="csrf_headers",
                    context="csp_directive",
                    detection_method="passive_http",
                    affected_asset=asset,
                    location=url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    verification_status=VerificationStatus.INFORMATIONAL,
                    evidence=f"Catatan CSP: {', '.join(weak_notes)}",
                    description="Beberapa directive Content-Security-Policy masih terlalu longgar atau belum lengkap.",
                    impact="Mengurangi efektivitas mitigasi defense-in-depth terhadap XSS/clickjacking.",
                    remediation="Tambahkan `object-src 'none'`, `frame-ancestors 'none'/'self'`, dan hindari wildcard/data: di script-src.",
                    cwe_ids=["CWE-693"],
                )
            )

    # 4. HSTS strength check on HTTPS
    hsts = lower.get("strict-transport-security", "")
    if url.startswith("https://") and hsts:
        age_match = re.search(r"max-age\s*=\s*(\d+)", hsts, flags=re.IGNORECASE)
        if age_match and int(age_match.group(1)) < _MIN_HSTS_AGE:
            findings.append(
                create_finding(
                    title="Short HSTS max-age Duration",
                    category="csrf_headers",
                    context="hsts_header",
                    detection_method="passive_http",
                    affected_asset=asset,
                    location=url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    verification_status=VerificationStatus.INFORMATIONAL,
                    evidence=f"Strict-Transport-Security: {redact_text(hsts, max_length=120)}",
                    description="Durasi `max-age` HSTS kurang dari 6 bulan (15768000 detik).",
                    impact="Jendela perlindungan terhadap downgrade attack lebih singkat.",
                    remediation="Pertimbangkan menaikkan `max-age=31536000; includeSubDomains` setelah verifikasi TLS subdomain.",
                    cwe_ids=["CWE-319"],
                )
            )

    # 5. Cache-Control on pages handling sessions or POST forms
    cache_ctrl = lower.get("cache-control", "").lower()
    if (has_session_cookie or post_forms) and "no-store" not in cache_ctrl:
        findings.append(
            create_finding(
                title="Missing 'Cache-Control: no-store' on Stateful Response",
                category="csrf_headers",
                context="cache_control",
                detection_method="passive_http",
                affected_asset=asset,
                location=url,
                discovery_tool=TOOL_NAME,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                verification_status=VerificationStatus.INFORMATIONAL,
                evidence=f"Cache-Control: {cache_ctrl or '<missing>'}",
                description="Halaman dengan cookie sesi atau form POST tidak melarang penyimpanan cache (`no-store`).",
                impact="Konten formulir/sesi berpotensi tertinggal di cache browser bersama atau proxy.",
                remediation="Tambahkan header `Cache-Control: no-store` untuk halaman sensitif/terautentikasi.",
                cwe_ids=["CWE-525"],
            )
        )

    return findings


def _analyze_request_security_source_impl(
    root: Path,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> tuple[list[Finding], int, bool]:
    """Inspect source code for disabled CSRF/CORS with deadline truncation tracking."""
    findings: list[Finding] = []
    scanned = 0
    deadline_hit: list[bool] = []
    truncated = False
    for path, rel, source in iter_safe_source_files(
        root,
        cancel_event=cancel_event,
        deadline=deadline,
        deadline_hit=deadline_hit,
    ):
        if detect_language_tag(path) == "text" and path.suffix.lower() not in {
            ".ini",
            ".cfg",
            ".conf",
            ".yaml",
            ".yml",
            ".toml",
        }:
            continue
        scanned += 1
        for lineno, line in enumerate(source.splitlines(), start=1):
            if is_deadline_hit(cancel_event=cancel_event, deadline=deadline):
                truncated = True
                break
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue
            for title, ctx, pattern, sev, desc, rem, cwes in _STATIC_REQ_RULES:
                if pattern.search(line):
                    findings.append(
                        create_finding(
                            title=title,
                            category="csrf_headers",
                            context=ctx,
                            detection_method="regex_pattern",
                            affected_asset=root.name,
                            location=f"{rel}:{lineno}",
                            discovery_tool=TOOL_NAME,
                            severity=sev,
                            confidence=Confidence.MEDIUM,
                            verification_status=VerificationStatus.POTENTIAL,
                            evidence=f"Pola {ctx} pada baris {lineno}: {redact_text(stripped, max_length=140)}",
                            description=desc,
                            impact="Melemahkan kontrol perlindungan lintas situs (CSRF/CORS).",
                            remediation=rem,
                            cwe_ids=cwes,
                        )
                    )
        if truncated:
            break
    if deadline_hit:
        truncated = True
    return findings, scanned, truncated


def analyze_request_security_source(
    root: Path,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> tuple[list[Finding], int]:
    """Inspect source code for disabled CSRF or wildcard CORS configuration."""
    findings, scanned, _truncated = _analyze_request_security_source_impl(
        root, cancel_event=cancel_event, deadline=deadline
    )
    return findings, scanned


class RequestSecurityEngine(DetectionEngine):
    """Dedicated CSRF, CORS, CSP, HSTS, and Cache-Control assessment engine."""

    name = TOOL_NAME
    category = "csrf_headers"

    def run(self, context: EngineContext) -> ToolExecutionResult:
        start = time.monotonic()
        if context.target.target_type == TargetType.LOCAL_PATH:
            findings, scanned, truncated = _analyze_request_security_source_impl(
                Path(context.target.normalized),
                cancel_event=context.cancel_event,
                deadline=context.deadline,
            )
            metadata: dict[str, object] = {"scanned_files": scanned}
            warnings: list[str] = []
            if truncated:
                metadata["truncated_by_deadline"] = True
                warnings.append(
                    "Batas waktu pemindaian tercapai; analisis CSRF/CORS kode sumber dihentikan lebih awal (hasil belum lengkap)."
                )
            return ToolExecutionResult(
                tool_name=self.name,
                tool_version=self.version,
                success=True,
                duration_seconds=round(time.monotonic() - start, 3),
                findings=findings,
                warnings=warnings,
                metadata=metadata,
            )

        if context.http_snapshot is None:
            return ToolExecutionResult(
                tool_name=self.name,
                tool_version=self.version,
                success=True,
                skipped=True,
                warnings=["Tidak ada respons HTTP untuk analisis CSRF/headers."],
            )

        asset = context.target.host or context.target.normalized
        findings = analyze_request_security_snapshot(context.http_snapshot, asset=asset)
        return ToolExecutionResult(
            tool_name=self.name,
            tool_version=self.version,
            success=True,
            duration_seconds=round(time.monotonic() - start, 3),
            findings=findings,
            metadata={"mode": "passive_only"},
        )
