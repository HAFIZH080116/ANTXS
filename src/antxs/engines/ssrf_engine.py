"""SSRF & Server-Side Request Security Engine (static outbound URL analysis + safe local policy helper)."""

from __future__ import annotations

import ast
import re
import threading
import time
from pathlib import Path

from antxs.core.exceptions import ScopeError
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
    is_deadline_hit,
    iter_safe_source_files,
)
from antxs.findings.normalizer import create_finding
from antxs.security.redaction import redact_text
from antxs.security.scope import ScopeManager

TOOL_NAME = "antxs-ssrf-engine"

_PYTHON_OUTBOUND_CALLS = frozenset(
    {
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.delete",
        "httpx.request",
        "urllib.request.urlopen",
        "urlopen",
    }
)
_ALLOWLIST_HINTS = (
    "allowlist",
    "whitelist",
    "allowed_hosts",
    "allowed_domains",
    "is_private",
    "is_loopback",
    "is_link_local",
    "ipaddress.",
    "is_redirect_in_scope",
    "validate_url",
)
_METADATA_LITERAL_RE = re.compile(
    r"(?i)(?:169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2|100\.100\.100\.200)"
)
_MULTILANG_SSRF_RE = re.compile(
    r"""(?i)(?:\bfetch\s*\(\s*(?:req\.|params\.|query\.|[a-z_]*url)|\baxios\.(?:get|post|request)\s*\(\s*(?:req\.|[a-z_]*url)|\bcurl_exec\s*\(|\bfile_get_contents\s*\(\s*\$_(?:GET|POST|REQUEST)|\bhttp\.Get\s*\(\s*(?:r\.URL|[a-z_]*url))"""
)


def evaluate_outbound_url_policy(
    url: str,
    scope_manager: ScopeManager,
    *,
    allow_internal: bool = False,
    resolve_dns: bool = False,
) -> tuple[bool, str]:
    """Safely evaluate whether an outbound URL violates SSRF/metadata protections (no network call)."""
    try:
        scope_manager.validate_target(
            url,
            allow_internal=allow_internal,
            resolve_dns=resolve_dns,
        )
        return True, "allowed"
    except ScopeError as exc:
        return False, str(exc)


def _scan_python_ssrf_ast(rel: str, source: str, asset: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError:
        return findings

    low_source = source.lower()
    has_validation_hint = any(hint in low_source for hint in _ALLOWLIST_HINTS)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 0)
        call_name = ""
        if isinstance(node.func, ast.Name):
            call_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            parent = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            call_name = f"{parent}.{node.func.attr}" if parent else node.func.attr

        if call_name not in _PYTHON_OUTBOUND_CALLS:
            continue
        if not node.args or isinstance(node.args[0], ast.Constant):
            continue

        follows_redirects = any(
            kw.arg in {"allow_redirects", "follow_redirects"}
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
            for kw in node.keywords
        )
        if has_validation_hint and not follows_redirects:
            continue

        sev = Severity.HIGH if follows_redirects else Severity.MEDIUM
        findings.append(
            create_finding(
                title=f"Potential SSRF: Outbound Request With Dynamic URL ({call_name})",
                category="ssrf",
                context="outbound_http_dynamic_url",
                detection_method="ast_python",
                affected_asset=asset,
                location=f"{rel}:{lineno}",
                discovery_tool=TOOL_NAME,
                severity=sev,
                confidence=Confidence.LOW,
                verification_status=VerificationStatus.POTENTIAL,
                evidence=(
                    f"{call_name}(<dynamic>) pada baris {lineno} "
                    f"(follow/allow_redirects={'True' if follows_redirects else 'default/unspecified'})."
                ),
                description=(
                    "Klien HTTP server-side menerima URL dinamis tanpa indikasi jelas allowlist domain "
                    "atau blokir IP internal/metadata."
                ),
                impact=(
                    "Jika URL dikontrol pengguna, server berpotensi diminta mengakses layanan internal "
                    "atau endpoint metadata cloud (tidak pernah diakses oleh ANTXS)."
                ),
                remediation=(
                    "Validasi skema (hanya http/https), terapkan allowlist host, blokir IP privat/loopback/link-local "
                    "pasca-resolusi DNS, dan nonaktifkan auto-redirect lintas scope."
                ),
                cwe_ids=["CWE-918"],
            )
        )
    return findings


def _analyze_ssrf_source_impl(
    root: Path,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> tuple[list[Finding], int, bool]:
    """Inspect local source code for SSRF sinks with deadline truncation tracking."""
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
        lang = detect_language_tag(path)
        if lang == "text":
            continue
        scanned += 1
        if lang == "python":
            findings.extend(_scan_python_ssrf_ast(rel, source, root.name))
            if is_deadline_hit(cancel_event=cancel_event, deadline=deadline):
                truncated = True
                break

        low_source = source.lower()
        has_guard = any(hint in low_source for hint in _ALLOWLIST_HINTS)

        for lineno, line in enumerate(source.splitlines(), start=1):
            if is_deadline_hit(cancel_event=cancel_event, deadline=deadline):
                truncated = True
                break
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue
            if (
                _METADATA_LITERAL_RE.search(line)
                and "blocked" not in line.lower()
                and "deny" not in line.lower()
            ):
                findings.append(
                    create_finding(
                        title="Cloud Metadata Endpoint Reference in Source Code",
                        category="ssrf",
                        context="cloud_metadata_literal",
                        detection_method="regex_pattern",
                        affected_asset=root.name,
                        location=f"{rel}:{lineno}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        verification_status=VerificationStatus.INFORMATIONAL,
                        evidence=f"Referensi endpoint metadata pada baris {lineno}: {redact_text(stripped, max_length=120)}",
                        description=(
                            "Kode memuat alamat endpoint metadata cloud. Pastikan bukan bagian dari alur "
                            "pengambilan URL bebas dan IMDSv2/blokir egress sudah diterapkan."
                        ),
                        impact="Berguna sebagai indikator risiko bila berpadu dengan kerentanan SSRF.",
                        remediation="Gunakan allowlist ketat untuk request keluar dan wajibkan IMDSv2.",
                        cwe_ids=["CWE-918"],
                    )
                )
            if lang != "python" and not has_guard and _MULTILANG_SSRF_RE.search(line):
                findings.append(
                    create_finding(
                        title="Potential SSRF: Server-Side Outbound Request Pattern",
                        category="ssrf",
                        context="outbound_http_dynamic_url",
                        detection_method="regex_pattern",
                        affected_asset=root.name,
                        location=f"{rel}:{lineno}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.LOW,
                        verification_status=VerificationStatus.POTENTIAL,
                        evidence=f"Pola outbound request pada baris {lineno}: {redact_text(stripped, max_length=140)}",
                        description=(
                            "Panggilan klien HTTP server-side menerima URL dinamis tanpa indikasi validasi "
                            "allowlist/IP internal (pola statis; tidak ada request jaringan dikirim)."
                        ),
                        impact="Berisiko SSRF jika URL dipengaruhi input pengguna.",
                        remediation="Terapkan allowlist domain, blokir IP privat/metadata, dan batasi redirect.",
                        cwe_ids=["CWE-918"],
                    )
                )
        if truncated:
            break
    if deadline_hit:
        truncated = True
    return findings, scanned, truncated


def analyze_ssrf_source(
    root: Path,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> tuple[list[Finding], int]:
    """Inspect local source code for SSRF sinks and cloud metadata endpoint references."""
    findings, scanned, _truncated = _analyze_ssrf_source_impl(
        root, cancel_event=cancel_event, deadline=deadline
    )
    return findings, scanned


class SsrfDetectionEngine(DetectionEngine):
    """Static SSRF risk indicator engine (never contacts metadata or external callbacks)."""

    name = TOOL_NAME
    category = "ssrf"

    def run(self, context: EngineContext) -> ToolExecutionResult:
        start = time.monotonic()
        if context.target.target_type != TargetType.LOCAL_PATH:
            return ToolExecutionResult(
                tool_name=self.name,
                tool_version=self.version,
                success=True,
                skipped=True,
                warnings=[
                    "Deteksi SSRF otomatis hanya dijalankan secara statis pada kode sumber lokal (tanpa callback/metadata eksternal)."
                ],
            )
        findings, scanned, truncated = _analyze_ssrf_source_impl(
            Path(context.target.normalized),
            cancel_event=context.cancel_event,
            deadline=context.deadline,
        )
        metadata: dict[str, object] = {"scanned_files": scanned, "active_metadata_requests": 0}
        warnings: list[str] = []
        if truncated:
            metadata["truncated_by_deadline"] = True
            warnings.append(
                "Batas waktu pemindaian tercapai; analisis SSRF kode sumber dihentikan lebih awal (hasil belum lengkap)."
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
