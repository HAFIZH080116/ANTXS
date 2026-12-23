"""Session Security Engine (passive cache/lifecycle inspection + local source patterns)."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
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
    detect_language_tag,
    iter_safe_source_files,
)
from antxs.engines.cookie_engine import parse_set_cookie
from antxs.findings.normalizer import create_finding

TOOL_NAME = "antxs-session-engine"


@dataclass(frozen=True)
class SyntheticAccountConfig:
    """Local-only synthetic staging account reference (values are never logged or reported)."""

    label: str
    role: str
    username_env_ref: str | None = None
    password_env_ref: str | None = None


_SESSION_CODE_RULES: tuple[tuple[str, re.Pattern[str], Severity, str, str, list[str]], ...] = (
    (
        "Session Cookie Secure Flag Disabled in Configuration",
        re.compile(
            r"""(?i)(?:SESSION_COOKIE_SECURE\s*=\s*False|cookie\s*:\s*\{[^}]*secure\s*:\s*false|session\.cookie_secure\s*=\s*(?:0|'0'|false))"""
        ),
        Severity.MEDIUM,
        "Konfigurasi aplikasi menonaktifkan flag Secure pada cookie sesi.",
        "Aktifkan `Secure=True` pada seluruh lingkungan HTTPS produksi dan staging.",
        ["CWE-614"],
    ),
    (
        "Session Cookie HttpOnly Flag Disabled in Configuration",
        re.compile(
            r"""(?i)(?:SESSION_COOKIE_HTTPONLY\s*=\s*False|cookie\s*:\s*\{[^}]*httpOnly\s*:\s*false|session\.cookie_httponly\s*=\s*(?:0|'0'|false))"""
        ),
        Severity.MEDIUM,
        "Konfigurasi aplikasi menonaktifkan flag HttpOnly pada cookie sesi.",
        "Aktifkan `HttpOnly=True` agar cookie sesi tidak dapat dibaca dari JavaScript.",
        ["CWE-1004"],
    ),
    (
        "Session SameSite Explicitly Disabled",
        re.compile(r"""(?i)SESSION_COOKIE_SAMESITE\s*=\s*(?:None|['"]None['"])"""),
        Severity.LOW,
        "Konfigurasi SameSite cookie sesi bernilai None (tanpa proteksi lintas situs default).",
        "Gunakan `SameSite='Lax'` atau `'Strict'` kecuali lintas situs benar-benar diperlukan dengan `Secure`.",
        ["CWE-1275"],
    ),
    (
        "Weak or Short Hardcoded Session Secret",
        re.compile(r"""(?i)(?:SECRET_KEY|SESSION_SECRET)\s*[:=]\s*["']([^"']{1,15})["']"""),
        Severity.HIGH,
        "Secret penandatangan sesi tampak hardcoded dan pendek (< 16 karakter).",
        "Gunakan secret acak kriptografis >= 256-bit yang disuntikkan melalui environment variable aman.",
        ["CWE-798", "CWE-326"],
    ),
    (
        "Long Permanent Session Lifetime Configured",
        re.compile(
            r"""(?i)PERMANENT_SESSION_LIFETIME\s*=\s*(?:timedelta\s*\(\s*days\s*=\s*(?:[4-9]\d|\d{3,}))"""
        ),
        Severity.LOW,
        "Masa berlaku sesi permanen diatur sangat panjang (>= 40 hari).",
        "Batasi masa berlaku sesi serta terapkan idle timeout dan rotasi sesi.",
        ["CWE-613"],
    ),
)

_LOGIN_DEF_RE = re.compile(
    r"(?i)(?:def\s+(?:login|sign_in|signin)|function\s+login|['\"]/login['\"])"
)
_REGEN_RE = re.compile(
    r"(?i)(?:session\.regenerate|session_regenerate_id|cycle_key|session\.clear|rotate_session|regenerate_session)"
)
_LOGOUT_DEF_RE = re.compile(
    r"(?i)(?:def\s+(?:logout|sign_out|signout)|function\s+logout|['\"]/logout['\"])"
)
_INVALIDATE_RE = re.compile(
    r"(?i)(?:session\.clear|session\.destroy|session_destroy|logout_user|invalidate|delete_cookie)"
)


def _analyze_session_source_impl(
    root: Path, *, context: EngineContext
) -> tuple[list[Finding], bool]:
    """Inspect local source code for session lifecycle with deadline truncation tracking."""
    findings: list[Finding] = []
    deadline_hit: list[bool] = []
    truncated = False
    for path, rel, source in iter_safe_source_files(
        root,
        cancel_event=context.cancel_event,
        deadline=context.deadline,
        deadline_hit=deadline_hit,
    ):
        lang = detect_language_tag(path)
        for lineno, line in enumerate(source.splitlines(), start=1):
            context.check_cancelled()
            if context.is_deadline_exceeded():
                truncated = True
                break
            for title, pattern, sev, desc, rem, cwes in _SESSION_CODE_RULES:
                if pattern.search(line):
                    if "placeholder" in line.lower() or "example" in line.lower():
                        continue
                    findings.append(
                        create_finding(
                            title=title,
                            category="session",
                            context=f"{lang}_config",
                            detection_method="regex_pattern",
                            affected_asset=root.name,
                            location=f"{rel}:{lineno}",
                            discovery_tool=TOOL_NAME,
                            severity=sev,
                            confidence=Confidence.MEDIUM,
                            verification_status=VerificationStatus.POTENTIAL,
                            evidence=f"Pola konfigurasi sesi terdeteksi pada baris {lineno} (nilai disamarkan).",
                            description=desc,
                            impact="Meningkatkan risiko pembajakan sesi, session fixation, atau kebocoran token.",
                            remediation=rem,
                            cwe_ids=cwes,
                        )
                    )
        if truncated:
            break

        context.check_cancelled()
        if context.is_deadline_exceeded():
            truncated = True
            break

        # Heuristic fixation check: login handler present without session regeneration call in same file
        if lang in {"python", "javascript", "typescript", "php"}:
            if _LOGIN_DEF_RE.search(source) and not _REGEN_RE.search(source):
                findings.append(
                    create_finding(
                        title="Login Flow Without Observed Session ID Rotation",
                        category="session",
                        context=f"{lang}_lifecycle",
                        detection_method="regex_pattern",
                        affected_asset=root.name,
                        location=rel,
                        discovery_tool=TOOL_NAME,
                        severity=Severity.LOW,
                        confidence=Confidence.LOW,
                        verification_status=VerificationStatus.NOT_VERIFIED,
                        evidence="Handler login ditemukan tanpa pola regenerasi ID sesi pada file yang sama.",
                        description=(
                            "Tidak teramati pemanggilan regenerasi/rotasi sesi di file handler login "
                            "(mungkin ditangani di middleware eksternal)."
                        ),
                        impact="Jika ID sesi tidak dirotasi setelah autentikasi, berisiko session fixation.",
                        remediation="Panggil regenerasi ID sesi segera setelah kredensial diverifikasi (mis. cycle_key / regenerate).",
                        cwe_ids=["CWE-384"],
                    )
                )
            if _LOGOUT_DEF_RE.search(source) and not _INVALIDATE_RE.search(source):
                findings.append(
                    create_finding(
                        title="Logout Flow Without Observed Session Invalidation",
                        category="session",
                        context=f"{lang}_lifecycle",
                        detection_method="regex_pattern",
                        affected_asset=root.name,
                        location=rel,
                        discovery_tool=TOOL_NAME,
                        severity=Severity.LOW,
                        confidence=Confidence.LOW,
                        verification_status=VerificationStatus.NOT_VERIFIED,
                        evidence="Handler logout ditemukan tanpa pola invalidasi sesi pada file yang sama.",
                        description=(
                            "Tidak teramati penghapusan/invalidasi sesi pada file handler logout "
                            "(perlu tinjauan manual bila ditangani di helper lain)."
                        ),
                        impact="Sesi lama berpotensi tetap valid setelah pengguna keluar.",
                        remediation="Invalidasi sesi server-side dan hapus cookie sesi saat logout.",
                        cwe_ids=["CWE-613"],
                    )
                )
    if deadline_hit:
        truncated = True
    return findings, truncated


def analyze_session_source(root: Path, *, context: EngineContext) -> list[Finding]:
    """Inspect local source code for session lifecycle, fixation, and cookie config indicators."""
    findings, _truncated = _analyze_session_source_impl(root, context=context)
    return findings


class SessionSecurityEngine(DetectionEngine):
    """Assesses session cache headers passively and session lifecycle patterns in local code."""

    name = TOOL_NAME
    category = "session"

    def run(self, context: EngineContext) -> ToolExecutionResult:
        start = time.monotonic()
        findings: list[Finding] = []
        if context.http_snapshot is not None:
            snap = context.http_snapshot
            has_session_cookie = any(
                (c := parse_set_cookie(raw)) is not None and c.is_session_like
                for raw in snap.set_cookie_headers
            )
            if has_session_cookie:
                cc = snap.headers.get("cache-control", "").lower()
                if "no-store" not in cc and "private" not in cc:
                    findings.append(
                        create_finding(
                            title="Session-Bearing Response Missing Restrictive Cache-Control",
                            category="session",
                            context="http_headers",
                            detection_method="passive_http",
                            affected_asset=context.target.host or context.target.normalized,
                            location=snap.final_url,
                            discovery_tool=self.name,
                            severity=Severity.LOW,
                            confidence=Confidence.MEDIUM,
                            verification_status=VerificationStatus.POTENTIAL,
                            evidence=f"Cache-Control: {cc or '(tidak ada)'}",
                            description=(
                                "Respons HTTP menetapkan cookie sesi tanpa directive "
                                "`Cache-Control: no-store` atau `private`."
                            ),
                            impact="Proxy bersama atau cache browser berpotensi menyimpan respons sensitif.",
                            remediation="Tambahkan `Cache-Control: no-store, private` pada respons ber-sesi.",
                            cwe_ids=["CWE-524"],
                        )
                    )
            return ToolExecutionResult(
                tool_name=self.name,
                tool_version=self.version,
                success=True,
                duration_seconds=round(time.monotonic() - start, 3),
                findings=findings,
            )

        if context.target.target_type == TargetType.LOCAL_PATH:
            findings, truncated = _analyze_session_source_impl(
                Path(context.target.normalized), context=context
            )
            warnings: list[str] = []
            metadata: dict[str, object] = {}
            if truncated:
                metadata["truncated_by_deadline"] = True
                warnings.append(
                    "Batas waktu pemindaian tercapai; analisis sesi kode sumber dihentikan lebih awal (hasil belum lengkap)."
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

        return ToolExecutionResult(
            tool_name=self.name,
            tool_version=self.version,
            success=True,
            skipped=True,
            warnings=["Tidak ada sumber kode lokal maupun snapshot HTTP untuk inspeksi sesi."],
        )
