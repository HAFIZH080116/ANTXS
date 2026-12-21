"""Dedicated Cookie Security Engine (per-cookie attributes, scope, duplicates, prefixes, URL leaks)."""

from __future__ import annotations

import re
import time
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse

from antxs.core.models import (
    Confidence,
    Finding,
    Severity,
    ToolExecutionResult,
    VerificationStatus,
)
from antxs.engines.base_engine import DetectionEngine, EngineContext, HttpSnapshot
from antxs.findings.normalizer import create_finding
from antxs.security.redaction import REDACTED

TOOL_NAME = "antxs-cookie-engine"
_SESSION_NAME_HINTS = (
    "session",
    "sess",
    "sid",
    "auth",
    "token",
    "jwt",
    "remember",
    "connect.sid",
    "phpsessid",
    "jsessionid",
)
_URL_COOKIE_LEAK_RE = re.compile(
    r"(?i)[?&](?:phpsessid|jsessionid|aspsessionid|sessionid|sid|sess_id|connect\.sid)=[^&\s\"'<>]{6,}"
)
_MAX_PERSISTENT_SECONDS = 365 * 24 * 3600


@dataclass(frozen=True)
class ParsedCookie:
    """Redacted metadata for a single Set-Cookie header (value is never stored)."""

    name: str
    secure: bool
    httponly: bool
    samesite: str | None
    domain: str | None
    path: str | None
    max_age: int | None
    expires_at: datetime | None

    @property
    def is_session_like(self) -> bool:
        low = self.name.lower()
        return any(hint in low for hint in _SESSION_NAME_HINTS)

    @property
    def redacted_summary(self) -> str:
        parts = [f"{self.name}={REDACTED}"]
        if self.secure:
            parts.append("Secure")
        if self.httponly:
            parts.append("HttpOnly")
        if self.samesite:
            parts.append(f"SameSite={self.samesite}")
        if self.domain:
            parts.append(f"Domain={self.domain}")
        if self.path:
            parts.append(f"Path={self.path}")
        if self.max_age is not None:
            parts.append(f"Max-Age={self.max_age}")
        return "; ".join(parts)


def parse_set_cookie(raw_header: str) -> ParsedCookie | None:
    """Parse one Set-Cookie header safely while immediately discarding the cookie value."""
    parts = [p.strip() for p in raw_header.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0].strip()
    if not name:
        return None

    secure = False
    httponly = False
    samesite: str | None = None
    domain: str | None = None
    path: str | None = None
    max_age: int | None = None
    expires_at: datetime | None = None

    for attr in parts[1:]:
        if "=" in attr:
            k, v = attr.split("=", 1)
            key = k.strip().lower()
            val = v.strip()
        else:
            key = attr.strip().lower()
            val = ""

        if key == "secure":
            secure = True
        elif key == "httponly":
            httponly = True
        elif key == "samesite":
            samesite = val or ""
        elif key == "domain":
            domain = val
        elif key == "path":
            path = val
        elif key == "max-age":
            try:
                max_age = int(val)
            except ValueError:
                max_age = None
        elif key == "expires" and val:
            try:
                dt = parsedate_to_datetime(val)
                expires_at = dt if dt.tzinfo else dt.replace(tzinfo=UTC)
            except (TypeError, ValueError):
                expires_at = None

    return ParsedCookie(
        name=name,
        secure=secure,
        httponly=httponly,
        samesite=samesite,
        domain=domain,
        path=path,
        max_age=max_age,
        expires_at=expires_at,
    )


def analyze_cookies_snapshot(snapshot: HttpSnapshot, *, asset: str) -> list[Finding]:
    """Analyze every cookie independently with contextual risk and strict redaction."""
    findings: list[Finding] = []
    parsed_list = [c for raw in snapshot.set_cookie_headers if (c := parse_set_cookie(raw))]
    is_https = snapshot.final_url.startswith("https://")
    host = (urlparse(snapshot.final_url).hostname or "").lower()
    now = datetime.now(UTC)

    counts = Counter(c.name.lower() for c in parsed_list)
    for dup_name, count in counts.items():
        if count > 1:
            findings.append(
                create_finding(
                    title=f"Duplicate Cookie Name Issued ({dup_name})",
                    category="cookie",
                    context="set_cookie_header",
                    detection_method="passive_http",
                    affected_asset=asset,
                    location=snapshot.final_url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence=f"Cookie '{dup_name}' dikirim {count} kali (nilai disamarkan).",
                    description=(
                        f"Server mengirim beberapa header Set-Cookie dengan nama '{dup_name}' "
                        "yang berpotensi menyebabkan inkonsistensi atribut sesi."
                    ),
                    impact="Browser dapat memakai cookie dengan atribut lebih lemah.",
                    remediation="Kirim satu header Set-Cookie kanonis dengan atribut keamanan konsisten.",
                    cwe_ids=["CWE-565"],
                )
            )

    for cookie in parsed_list:
        redacted = cookie.redacted_summary
        is_sess = cookie.is_session_like

        # Prefix hygiene (__Host- and __Secure-)
        if cookie.name.startswith("__Host-"):
            if not cookie.secure or cookie.domain is not None or cookie.path != "/":
                findings.append(
                    create_finding(
                        title=f"Invalid __Host- Cookie Prefix Configuration ({cookie.name})",
                        category="cookie",
                        context="set_cookie_header",
                        detection_method="passive_http",
                        affected_asset=asset,
                        location=snapshot.final_url,
                        discovery_tool=TOOL_NAME,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        verification_status=VerificationStatus.POTENTIAL,
                        evidence=redacted,
                        description=(
                            f"Cookie '{cookie.name}' memakai prefix __Host- tetapi melanggar syarat "
                            "(wajib Secure, Path=/, tanpa atribut Domain)."
                        ),
                        impact="Browser modern akan menolak cookie atau melemahkan isolasi origin.",
                        remediation="Tetapkan `Secure; Path=/` dan hapus atribut `Domain`.",
                        cwe_ids=["CWE-614"],
                    )
                )
        elif cookie.name.startswith("__Secure-") and not cookie.secure:
            findings.append(
                create_finding(
                    title=f"Invalid __Secure- Cookie Prefix Without Secure ({cookie.name})",
                    category="cookie",
                    context="set_cookie_header",
                    detection_method="passive_http",
                    affected_asset=asset,
                    location=snapshot.final_url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence=redacted,
                    description=f"Cookie '{cookie.name}' memakai prefix __Secure- tanpa flag Secure.",
                    impact="Atribut prefix tidak valid dan melanggar kebijakan transport aman.",
                    remediation="Tambahkan atribut `Secure` pada cookie tersebut.",
                    cwe_ids=["CWE-614"],
                )
            )

        # Secure flag
        if is_https and not cookie.secure:
            findings.append(
                create_finding(
                    title=f"Cookie '{cookie.name}' Missing Secure Attribute",
                    category="cookie",
                    context="set_cookie_header",
                    detection_method="passive_http",
                    affected_asset=asset,
                    location=snapshot.final_url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.MEDIUM if is_sess else Severity.LOW,
                    confidence=Confidence.HIGH,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence=redacted,
                    description=f"Cookie '{cookie.name}' dikirim lewat HTTPS tanpa flag Secure.",
                    impact="Cookie berisiko dikirim melalui HTTP polos saat terjadi downgrade.",
                    remediation="Tambahkan atribut `Secure` pada seluruh cookie sensitif/sesi.",
                    cwe_ids=["CWE-614"],
                )
            )

        # HttpOnly flag
        if not cookie.httponly:
            findings.append(
                create_finding(
                    title=f"Cookie '{cookie.name}' Missing HttpOnly Attribute",
                    category="cookie",
                    context="set_cookie_header",
                    detection_method="passive_http",
                    affected_asset=asset,
                    location=snapshot.final_url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.MEDIUM if is_sess else Severity.LOW,
                    confidence=Confidence.HIGH,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence=redacted,
                    description=(
                        f"Cookie '{cookie.name}' dapat diakses dari JavaScript (`document.cookie`) "
                        "karena flag HttpOnly tidak aktif."
                    ),
                    impact=(
                        "Jika terjadi kerentanan XSS, cookie tanpa HttpOnly dapat dibaca skrip. "
                        "Flag ini sendiri bukan eksploitasi langsung tanpa kondisi XSS."
                    ),
                    remediation="Aktifkan atribut `HttpOnly` terutama untuk cookie sesi/autentikasi.",
                    cwe_ids=["CWE-1004"],
                )
            )

        # SameSite attribute
        if cookie.samesite is None:
            findings.append(
                create_finding(
                    title=f"Cookie '{cookie.name}' Missing SameSite Attribute",
                    category="cookie",
                    context="set_cookie_header",
                    detection_method="passive_http",
                    affected_asset=asset,
                    location=snapshot.final_url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence=redacted,
                    description=f"Cookie '{cookie.name}' tidak menentukan kebijakan SameSite secara eksplisit.",
                    impact="Mengurangi perlindungan eksplisit terhadap pengiriman cookie lintas situs (CSRF).",
                    remediation="Tetapkan `SameSite=Lax` atau `SameSite=Strict` sesuai kebutuhan alur aplikasi.",
                    cwe_ids=["CWE-1275"],
                )
            )
        elif cookie.samesite.lower() == "none" and not cookie.secure:
            findings.append(
                create_finding(
                    title=f"Cookie '{cookie.name}' Uses SameSite=None Without Secure",
                    category="cookie",
                    context="set_cookie_header",
                    detection_method="passive_http",
                    affected_asset=asset,
                    location=snapshot.final_url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence=redacted,
                    description=f"Cookie '{cookie.name}' menyetel SameSite=None tanpa Secure.",
                    impact="Konfigurasi tidak konsisten; cookie berisiko ditolak atau bocor lintas transport.",
                    remediation="Tambahkan `Secure` atau ubah menjadi `SameSite=Lax`/`Strict`.",
                    cwe_ids=["CWE-614", "CWE-1275"],
                )
            )

        # Overly broad Domain scope
        if cookie.domain:
            clean_dom = cookie.domain.lstrip(".").lower()
            if cookie.domain.startswith(".") or (host and host.endswith(f".{clean_dom}")):
                findings.append(
                    create_finding(
                        title=f"Overly Broad Cookie Domain Scope ({cookie.name})",
                        category="cookie",
                        context="set_cookie_header",
                        detection_method="passive_http",
                        affected_asset=asset,
                        location=snapshot.final_url,
                        discovery_tool=TOOL_NAME,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        verification_status=VerificationStatus.INFORMATIONAL,
                        evidence=redacted,
                        description=f"Cookie '{cookie.name}' berlaku luas pada domain '{cookie.domain}'.",
                        impact="Subdomain lain yang kurang aman dapat menerima atau memengaruhi cookie ini.",
                        remediation="Hapus atribut `Domain` agar cookie terbatas pada host penerbit (host-only).",
                        cwe_ids=["CWE-1275"],
                    )
                )

        # Session cookie overly long persistence
        if is_sess:
            ttl_seconds: float | None = None
            if cookie.max_age is not None:
                ttl_seconds = float(cookie.max_age)
            elif cookie.expires_at is not None:
                ttl_seconds = (cookie.expires_at - now).total_seconds()
            if ttl_seconds is not None and ttl_seconds > _MAX_PERSISTENT_SECONDS:
                days = int(ttl_seconds // 86400)
                findings.append(
                    create_finding(
                        title=f"Long-Lived Session Cookie ({cookie.name}, ~{days} days)",
                        category="cookie",
                        context="set_cookie_header",
                        detection_method="passive_http",
                        affected_asset=asset,
                        location=snapshot.final_url,
                        discovery_tool=TOOL_NAME,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        verification_status=VerificationStatus.POTENTIAL,
                        evidence=redacted,
                        description=f"Cookie sesi '{cookie.name}' memiliki masa berlaku sangat panjang (~{days} hari).",
                        impact="Memperpanjang jendela penyalahgunaan bila token sesi bocor.",
                        remediation="Kurangi masa berlaku sesi sesuai kebijakan keamanan (mis. jam/hari terbatas).",
                        cwe_ids=["CWE-613"],
                    )
                )

    # Check cookie/session identifiers leaked in URL query strings
    if _URL_COOKIE_LEAK_RE.search(snapshot.final_url) or _URL_COOKIE_LEAK_RE.search(
        snapshot.body[:50_000]
    ):
        findings.append(
            create_finding(
                title="Potential Session Identifier Exposed in URL Query String",
                category="cookie",
                context="url_or_body",
                detection_method="passive_http",
                affected_asset=asset,
                location=snapshot.final_url,
                discovery_tool=TOOL_NAME,
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                verification_status=VerificationStatus.POTENTIAL,
                evidence="Pola parameter sesi URL terdeteksi (nilai disamarkan).",
                description="Parameter mirip ID sesi muncul pada URL atau tautan respons HTML.",
                impact="ID sesi dalam URL rentan terekam di log proxy, riwayat browser, dan header Referer.",
                remediation="Kirim ID sesi hanya melalui cookie berflag Secure+HttpOnly, bukan query string.",
                cwe_ids=["CWE-598"],
            )
        )

    return findings


class CookieSecurityEngine(DetectionEngine):
    """Dedicated cookie security analyzer reusing shared HttpSnapshot."""

    name = TOOL_NAME
    category = "cookie"

    def run(self, context: EngineContext) -> ToolExecutionResult:
        start = time.monotonic()
        if context.http_snapshot is None:
            return ToolExecutionResult(
                tool_name=self.name,
                tool_version=self.version,
                success=True,
                skipped=True,
                warnings=["Tidak ada respons HTTP untuk analisis cookie."],
            )
        findings = analyze_cookies_snapshot(
            context.http_snapshot,
            asset=context.target.host or context.target.normalized,
        )
        return ToolExecutionResult(
            tool_name=self.name,
            tool_version=self.version,
            success=True,
            duration_seconds=round(time.monotonic() - start, 3),
            findings=findings,
            metadata={"cookies_inspected": len(context.http_snapshot.set_cookie_headers)},
        )
