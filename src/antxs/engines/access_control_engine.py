"""Access Control & Authorization Engine (IDOR/BOLA/BFLA/RBAC/mass-assignment static indicators)."""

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

TOOL_NAME = "antxs-access-control-engine"

_ADMIN_ROUTE_RE = re.compile(
    r"""(?i)(?:@app\.(?:get|post|put|patch|delete)|@router\.(?:get|post|put|patch|delete)|router\.(?:get|post|put|patch|delete)|app\.(?:get|post|put|patch|delete))\s*\(\s*["'][^"']*(?:/admin|/internal|/manage|/roles|/permissions)[^"']*["']"""
)
_OBJECT_ID_ROUTE_RE = re.compile(
    r"""(?i)(?:@app\.|@router\.|app\.|router\.)(?:get|post|put|patch|delete)\s*\(\s*["'][^"']*(?:\{[a-z_]*id\}|<[^>]*id>|:[a-z_]*id)[^"']*["']"""
)
_AUTH_GUARD_HINTS = (
    "depends(",
    "login_required",
    "permission_required",
    "roles_required",
    "require_auth",
    "require_role",
    "authorize",
    "is_authenticated",
    "is_admin",
    "current_user",
    "jwt_required",
    "authmiddleware",
    "checkpermission",
)
_OWNERSHIP_HINTS = (
    "owner_id",
    "user_id",
    "current_user",
    "request.user",
    "req.user",
    "auth::id",
    "get_jwt_identity",
)
_MASS_ASSIGN_RE = re.compile(
    r"""(?i)(?:\.objects\.create\(\s*\*\*\s*request\.(?:data|POST|json)|Model::create\(\s*\$request->all\(\)\s*\)|Object\.assign\([^,]+,\s*req\.body\))"""
)


def _analyze_access_control_source_impl(
    root: Path, *, context: EngineContext
) -> tuple[list[Finding], bool]:
    """Identify potential missing RBAC/ownership checks with deadline truncation tracking."""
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
        lines = source.splitlines()
        for idx, line in enumerate(lines):
            context.check_cancelled()
            if context.is_deadline_exceeded():
                truncated = True
                break
            lineno = idx + 1
            window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 10)]).lower()

            if _ADMIN_ROUTE_RE.search(line) and not any(g in window for g in _AUTH_GUARD_HINTS):
                findings.append(
                    create_finding(
                        title="Administrative Route Without Observed Authorization Guard",
                        category="access_control",
                        context=f"{lang}_route",
                        detection_method="regex_pattern",
                        affected_asset=root.name,
                        location=f"{rel}:{lineno}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.HIGH,
                        confidence=Confidence.LOW,
                        verification_status=VerificationStatus.POTENTIAL,
                        evidence=f"Route administratif pada baris {lineno} tanpa indikator guard otorisasi lokal.",
                        description=(
                            "Endpoint administratif tidak menampilkan middleware/decorator otorisasi "
                            "di sekitar definisi route (mungkin dilindungi secara global)."
                        ),
                        impact="Jika tidak ada proteksi global, berpotensi Broken Function Level Authorization (BFLA).",
                        remediation="Terapkan pemeriksaan peran/izin eksplisit (RBAC) di server pada seluruh route administratif.",
                        cwe_ids=["CWE-862"],
                    )
                )

            if _OBJECT_ID_ROUTE_RE.search(line) and not any(o in window for o in _OWNERSHIP_HINTS):
                findings.append(
                    create_finding(
                        title="Object-ID Route Needs Ownership Check Review (Potential BOLA/IDOR)",
                        category="access_control",
                        context=f"{lang}_route",
                        detection_method="regex_pattern",
                        affected_asset=root.name,
                        location=f"{rel}:{lineno}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.LOW,
                        verification_status=VerificationStatus.NOT_VERIFIED,
                        evidence=f"Route berparameter ID objek pada baris {lineno} tanpa referensi kepemilikan lokal.",
                        description=(
                            "Endpoint menerima identifier objek tanpa referensi pemeriksaan kepemilikan "
                            "pengguna di sekitar blok handler. Memerlukan verifikasi dengan dua akun uji sintetis."
                        ),
                        impact="Jika pemeriksaan kepemilikan tidak ada, berisiko IDOR/BOLA (akses lintas akun).",
                        remediation="Verifikasi di server bahwa objek yang diakses benar-benar dimiliki atau diizinkan untuk identitas aktif.",
                        cwe_ids=["CWE-639", "CWE-862"],
                    )
                )

            if _MASS_ASSIGN_RE.search(line):
                findings.append(
                    create_finding(
                        title="Potential Mass Assignment From Raw Request Body",
                        category="access_control",
                        context=f"{lang}_source",
                        detection_method="regex_pattern",
                        affected_asset=root.name,
                        location=f"{rel}:{lineno}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        verification_status=VerificationStatus.POTENTIAL,
                        evidence=f"Pola mass assignment terdeteksi pada baris {lineno}.",
                        description="Data request mentah diteruskan langsung ke pembuatan/pembaruan model.",
                        impact="Pengguna berpotensi mengubah properti sensitif seperti `role` atau `is_admin` (API3:2023).",
                        remediation="Gunakan allowlist field/DTO/Pydantic schema eksplisit sebelum menyimpan ke basis data.",
                        cwe_ids=["CWE-915"],
                    )
                )
        if truncated:
            break
    if deadline_hit:
        truncated = True
    return findings, truncated


def analyze_access_control_source(root: Path, *, context: EngineContext) -> list[Finding]:
    """Identify potential missing RBAC/ownership checks and mass-assignment patterns statically."""
    findings, _truncated = _analyze_access_control_source_impl(root, context=context)
    return findings


class AccessControlEngine(DetectionEngine):
    """Static authorization/RBAC/IDOR/BOLA/mass-assignment indicator analyzer."""

    name = TOOL_NAME
    category = "access_control"

    def run(self, context: EngineContext) -> ToolExecutionResult:
        start = time.monotonic()
        if context.target.target_type != TargetType.LOCAL_PATH:
            return ToolExecutionResult(
                tool_name=self.name,
                tool_version=self.version,
                success=True,
                skipped=True,
                warnings=[
                    "Audit otorisasi dinamis membutuhkan minimal dua akun sintetis staging terotorisasi; "
                    "target non-lokal dilewati."
                ],
            )
        findings, truncated = _analyze_access_control_source_impl(
            Path(context.target.normalized), context=context
        )
        warnings: list[str] = []
        metadata: dict[str, object] = {}
        if truncated:
            metadata["truncated_by_deadline"] = True
            warnings.append(
                "Batas waktu pemindaian tercapai; analisis kontrol akses kode sumber dihentikan lebih awal (hasil belum lengkap)."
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
