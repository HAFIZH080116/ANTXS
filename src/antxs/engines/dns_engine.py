"""Built-in safe DNS hygiene inspector (A/AAAA, SPF, DMARC, CAA)."""

from __future__ import annotations

import ipaddress
import math
import shutil
import threading
import time

from antxs.core.exceptions import ScanCancelledError, ScopeError, ToolExecutionError
from antxs.core.models import (
    Confidence,
    Finding,
    ResolvedTarget,
    Severity,
    TargetType,
    ToolExecutionResult,
)
from antxs.core.subprocess_runner import run_safe_subprocess
from antxs.findings.normalizer import create_finding
from antxs.security.http_client import resolve_host_bounded
from antxs.security.scope import ScopeManager

TOOL_NAME = "antxs-dns"


def _query_txt_dig(
    name: str,
    record_type: str = "TXT",
    timeout: float = 5.0,
    *,
    cancel_event: threading.Event | None = None,
) -> list[str] | None:
    """Query DNS via dig with tri-state semantics: [] empty ok, list found, None error/timeout."""
    if not shutil.which("dig") or timeout <= 0:
        return None
    dig_time = max(1, min(3, math.ceil(timeout)))
    try:
        res = run_safe_subprocess(
            ["dig", "+short", f"+time={dig_time}", "+tries=1", record_type, name],
            timeout=timeout,
            isolate_home=False,
            cancel_event=cancel_event,
        )
        if res.returncode != 0 or res.timed_out:
            return None
        return [line.strip().strip('"') for line in res.stdout.splitlines() if line.strip()]
    except (OSError, ToolExecutionError, ValueError):
        return None


def run_dns_hygiene(
    target: ResolvedTarget,
    *,
    offline: bool = False,
    timeout: float = 10.0,
    scope_manager: ScopeManager | None = None,
    allow_internal: bool | None = None,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> ToolExecutionResult:
    """Inspect DNS resolution and defensive email/CA records (SPF, DMARC, CAA)."""
    start = time.monotonic()
    local_deadline = start + max(0.0, timeout)
    effective_deadline = min(local_deadline, deadline) if deadline is not None else local_deadline

    def _check_cancel() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Inspeksi DNS dibatalkan oleh pengguna.")

    def _remaining() -> float:
        return effective_deadline - time.monotonic()

    if offline:
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=True,
            skipped=True,
            warnings=["Mode offline aktif; inspeksi DNS eksternal dilewati."],
        )
    if target.target_type not in {TargetType.DOMAIN, TargetType.URL} or not target.host:
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=True,
            skipped=True,
            warnings=["Target bukan domain/URL; inspeksi DNS dilewati."],
        )
    if target.is_internal or target.host == "localhost":
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=True,
            skipped=True,
            warnings=["Target internal/localhost; pemeriksaan SPF/DMARC/CAA dilewati."],
        )

    _check_cancel()
    rem = _remaining()
    if rem <= 0:
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=True,
            duration_seconds=round(time.monotonic() - start, 3),
            warnings=["Batas waktu inspeksi DNS tercapai sebelum resolusi dimulai."],
        )

    host = target.host
    findings: list[Finding] = []
    warnings: list[str] = []
    resolved_ips: list[str] = []
    checker = scope_manager if scope_manager is not None else ScopeManager()
    effective_internal = target.is_internal if allow_internal is None else allow_internal

    try:
        infos = resolve_host_bounded(
            host,
            target.port or 443,
            timeout=min(rem, 5.0),
            cancel_event=cancel_event,
        )
        seen_ips: set[str] = set()
        for info in infos:
            try:
                addr_str = str(info[4][0])
                ip_obj = ipaddress.ip_address(addr_str)
            except (IndexError, TypeError, ValueError) as exc:
                raise ScopeError(
                    f"Hasil resolusi DNS tidak valid untuk {host} (fail-closed)."
                ) from exc
            checker._check_ip_policy(ip_obj, allow_internal=effective_internal)
            seen_ips.add(addr_str)
        if not seen_ips:
            raise ScopeError(f"Tidak ada alamat IP valid yang teresolusi untuk {host}.")
        resolved_ips = sorted(seen_ips)
    except ScopeError as exc:
        warnings.append(f"Resolusi DNS diblokir atau gagal untuk {host}: {exc.message}")
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=False,
            duration_seconds=round(time.monotonic() - start, 3),
            error_message=f"DNS lookup gagal/diblokir untuk {host}: {exc.message}",
            warnings=warnings,
        )

    findings.append(
        create_finding(
            title="DNS Address Resolution Summary",
            affected_asset=host,
            location=host,
            discovery_tool=TOOL_NAME,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            evidence=f"Resolved IPs: {', '.join(resolved_ips)}",
            description=f"Domain {host} mengarah ke alamat IP yang tercatat.",
            impact="Observasi informasional inventaris aset jaringan.",
            remediation="Pastikan seluruh IP tujuan masih aktif dan sesuai inventaris resmi.",
        )
    )

    dns_records_summary: dict[str, list[str]] = {"A_AAAA": resolved_ips}
    if shutil.which("dig"):
        deadline_hit = False

        def _bounded_dig(name: str, record_type: str, cap: float, label: str) -> list[str] | None:
            nonlocal deadline_hit
            _check_cancel()
            left = _remaining()
            if left <= 0:
                deadline_hit = True
                warnings.append(
                    "Batas waktu inspeksi DNS tercapai; query DNS berikutnya dihentikan."
                )
                return None
            result = _query_txt_dig(
                name,
                record_type,
                timeout=min(left, cap),
                cancel_event=cancel_event,
            )
            if result is None:
                warnings.append(
                    f"Query DNS {record_type} untuk {name} gagal atau timeout; "
                    f"pemeriksaan {label} dilewati."
                )
            return result

        for rtype in ("CNAME", "MX", "NS"):
            vals = _bounded_dig(host, rtype, 5.0, rtype)
            if deadline_hit:
                break
            if vals:
                dns_records_summary[rtype] = vals[:10]

        if not deadline_hit:
            txt_records = _bounded_dig(host, "TXT", 6.0, "SPF")
            if txt_records is not None and not any("v=spf1" in r.lower() for r in txt_records):
                findings.append(
                    create_finding(
                        title="Missing SPF DNS Record",
                        affected_asset=host,
                        location=host,
                        discovery_tool=TOOL_NAME,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        evidence="Tidak ditemukan TXT record dengan 'v=spf1'.",
                        description="Domain tidak memiliki kebijakan Sender Policy Framework (SPF).",
                        impact="Jika domain digunakan untuk email, domain lebih mudah dipalsukan (spoofing).",
                        remediation="Tambahkan TXT record SPF (mis. `v=spf1 -all` jika tidak mengirim email).",
                        cwe_ids=["CWE-200"],
                    )
                )

        if not deadline_hit:
            dmarc_records = _bounded_dig(f"_dmarc.{host}", "TXT", 6.0, "DMARC")
            if dmarc_records is not None and not any(
                "v=dmarc1" in r.lower() for r in dmarc_records
            ):
                findings.append(
                    create_finding(
                        title="Missing DMARC DNS Record",
                        affected_asset=host,
                        location=f"_dmarc.{host}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        evidence=f"Tidak ditemukan TXT record pada _dmarc.{host}.",
                        description="Kebijakan DMARC tidak ditemukan pada DNS domain.",
                        impact="Mengurangi perlindungan domain terhadap phishing dan email spoofing.",
                        remediation="Publikasikan record `_dmarc` bertahap mulai dari `v=DMARC1; p=none;` hingga `p=reject;`.",
                    )
                )

        if not deadline_hit:
            caa_records = _bounded_dig(host, "CAA", 6.0, "CAA")
            if caa_records is not None and not caa_records:
                findings.append(
                    create_finding(
                        title="Missing CAA DNS Record",
                        affected_asset=host,
                        location=host,
                        discovery_tool=TOOL_NAME,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.MEDIUM,
                        evidence="Tidak ditemukan CAA record.",
                        description="Domain belum membatasi Certificate Authority (CA) yang berhak menerbitkan sertifikat.",
                        impact="CA mana pun secara teknis dapat menerbitkan sertifikat jika validasi domain terkompromi.",
                        remediation="Tambahkan CAA record untuk CA resmi yang Anda gunakan.",
                    )
                )

    return ToolExecutionResult(
        tool_name=TOOL_NAME,
        tool_version="builtin-1.0",
        success=True,
        duration_seconds=round(time.monotonic() - start, 3),
        findings=findings,
        warnings=warnings,
        metadata={"resolved_ips": resolved_ips, "records": dns_records_summary},
    )
