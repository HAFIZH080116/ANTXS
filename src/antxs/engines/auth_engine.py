"""Authentication Security Engine (config, password policy, JWT verify flags, reset tokens, enumeration)."""

from __future__ import annotations

import re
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
    detect_language_tag,
    iter_safe_source_files,
)
from antxs.findings.normalizer import create_finding

TOOL_NAME = "antxs-auth-engine"

_AUTH_RULES: tuple[tuple[str, re.Pattern[str], Severity, str, str, list[str]], ...] = (
    (
        "JWT Signature Verification Disabled",
        re.compile(
            r"""(?i)["']verify_signature["']\s*:\s*False|verify\s*=\s*False.*jwt|jwt\.decode\([^)]*options\s*=\s*\{[^}]*["']verify_signature["']\s*:\s*False"""
        ),
        Severity.HIGH,
        "Konfigurasi dekode JWT tampak menonaktifkan verifikasi tanda tangan kriptografi.",
        "Selalu aktifkan verifikasi tanda tangan JWT dan tetapkan allowlist algoritma eksplisit (mis. RS256/EdDSA).",
        ["CWE-347", "CWE-287"],
    ),
    (
        "JWT Accepts 'none' Algorithm",
        re.compile(r"""(?i)algorithms\s*=\s*\[[^\]]*["']none["']"""),
        Severity.HIGH,
        "Daftar algoritma JWT yang diizinkan memuat 'none'.",
        "Hapus 'none' dari daftar `algorithms` dan tolak token tanpa tanda tangan valid.",
        ["CWE-347"],
    ),
    (
        "Weak Password Hashing Pattern (MD5/SHA1)",
        re.compile(r"""(?i)(?:md5|sha1)\s*\([^)]*(?:password|passwd|pwd)"""),
        Severity.HIGH,
        "Kata sandi tampak diproses menggunakan algoritma hash cepat/lemah (MD5/SHA1).",
        "Gunakan KDF khusus kata sandi seperti Argon2id, scrypt, atau bcrypt dengan salt unik.",
        ["CWE-327", "CWE-916"],
    ),
    (
        "Predictable Password Reset / Auth Token Generation",
        re.compile(
            r"""(?i)(?:reset_token|auth_token|otp|verify_code)\s*=\s*(?:str\()?(?:random\.|math\.random)"""
        ),
        Severity.HIGH,
        "Token autentikasi/reset tampak dibuat dengan PRNG non-kriptografis.",
        "Gunakan generator CSPRNG seperti `secrets.token_urlsafe()` (Python) atau `crypto.randomBytes()` (Node.js).",
        ["CWE-338"],
    ),
    (
        "Plaintext Password Direct Equality Comparison",
        re.compile(
            r"""(?i)\b(?:password|passwd)\s*==\s*(?:user\.password|stored_password|db_password)"""
        ),
        Severity.MEDIUM,
        "Perbandingan kata sandi langsung (`==`) berisiko penyimpanan plaintext atau timing side-channel.",
        "Simpan hash Argon2id/bcrypt dan verifikasi menggunakan fungsi library constant-time.",
        ["CWE-256", "CWE-208"],
    ),
    (
        "Weak Minimum Password Length Policy (< 8)",
        re.compile(
            r"""(?i)(?:min_password_length|password_min_length|minlength)\s*[:=]\s*([1-7])\b"""
        ),
        Severity.LOW,
        "Batas panjang minimum kata sandi tampak kurang dari 8 karakter.",
        "Tingkatkan kebijakan minimal menjadi 12 karakter (atau minimal 8 karakter dengan pemeriksaan kata sandi lemah).",
        ["CWE-521"],
    ),
    (
        "Verbose Authentication Error (Account Enumeration Risk)",
        re.compile(
            r"""(?i)["'](?:user(?:name)? not found|email does not exist|invalid username, password ok|account not registered)["']"""
        ),
        Severity.LOW,
        "Pesan kesalahan autentikasi membedakan apakah akun terdaftar atau tidak.",
        "Gunakan pesan error generik seperti 'Email atau kata sandi tidak valid' serta rate limiting.",
        ["CWE-204", "CWE-200"],
    ),
)


def _analyze_auth_source_impl(root: Path, *, context: EngineContext) -> tuple[list[Finding], bool]:
    """Statically inspect authentication configuration with deadline truncation tracking."""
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
            for title, pattern, sev, desc, rem, cwes in _AUTH_RULES:
                if pattern.search(line):
                    findings.append(
                        create_finding(
                            title=title,
                            category="authentication",
                            context=f"{lang}_source",
                            detection_method="regex_pattern",
                            affected_asset=root.name,
                            location=f"{rel}:{lineno}",
                            discovery_tool=TOOL_NAME,
                            severity=sev,
                            confidence=Confidence.MEDIUM,
                            verification_status=VerificationStatus.POTENTIAL,
                            evidence=f"Indikator autentikasi terdeteksi pada baris {lineno} (nilai sensitif tidak ditampilkan).",
                            description=desc,
                            impact="Berpotensi melemahkan verifikasi identitas atau mempermudah penyalahgunaan akun.",
                            remediation=rem,
                            cwe_ids=cwes,
                        )
                    )
        if truncated:
            break
    if deadline_hit:
        truncated = True
    return findings, truncated


def analyze_auth_source(root: Path, *, context: EngineContext) -> list[Finding]:
    """Statically inspect authentication, password policy, reset token, and JWT configuration."""
    findings, _truncated = _analyze_auth_source_impl(root, context=context)
    return findings


class AuthSecurityEngine(DetectionEngine):
    """Static authentication configuration analyzer (zero brute-force, zero enumeration)."""

    name = TOOL_NAME
    category = "authentication"

    def run(self, context: EngineContext) -> ToolExecutionResult:
        start = time.monotonic()
        if context.target.target_type == TargetType.LOCAL_PATH:
            findings, truncated = _analyze_auth_source_impl(
                Path(context.target.normalized), context=context
            )
            warnings: list[str] = []
            metadata: dict[str, object] = {}
            if truncated:
                metadata["truncated_by_deadline"] = True
                warnings.append(
                    "Batas waktu pemindaian tercapai; analisis autentikasi kode sumber dihentikan lebih awal (hasil belum lengkap)."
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

        if context.http_snapshot is not None:
            http_findings: list[Finding] = []
            snap = context.http_snapshot
            www_auth = snap.headers.get("www-authenticate", "")
            if www_auth.lower().startswith("basic") and not snap.final_url.startswith("https://"):
                http_findings.append(
                    create_finding(
                        title="HTTP Basic Authentication Over Unencrypted HTTP",
                        category="authentication",
                        context="http_headers",
                        detection_method="passive_http",
                        affected_asset=context.target.host or context.target.normalized,
                        location=snap.final_url,
                        discovery_tool=self.name,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        verification_status=VerificationStatus.POTENTIAL,
                        evidence="WWW-Authenticate: Basic pada koneksi HTTP polos.",
                        description="Layanan meminta kredensial HTTP Basic tanpa enkripsi TLS.",
                        impact="Kredensial (base64) dapat dibaca langsung di jaringan.",
                        remediation="Wajibkan HTTPS/TLS untuk seluruh endpoint autentikasi.",
                        cwe_ids=["CWE-319", "CWE-287"],
                    )
                )
            return ToolExecutionResult(
                tool_name=self.name,
                tool_version=self.version,
                success=True,
                duration_seconds=round(time.monotonic() - start, 3),
                findings=http_findings,
            )

        return ToolExecutionResult(
            tool_name=self.name,
            tool_version=self.version,
            success=True,
            skipped=True,
            warnings=["Tidak ada target kode sumber atau HTTP snapshot untuk audit autentikasi."],
        )
