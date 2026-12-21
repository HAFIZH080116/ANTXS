"""Built-in safe DNS hygiene inspector (A/AAAA, SPF, DMARC, CAA)."""

from __future__ import annotations

import shutil
import socket
import time

from antxs.core.exceptions import ToolExecutionError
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

TOOL_NAME = "antxs-dns"


def _query_txt_dig(name: str, record_type: str = "TXT", timeout: float = 5.0) -> list[str]:
    if not shutil.which("dig"):
        return []
    try:
        res = run_safe_subprocess(
            ["dig", "+short", "+time=3", "+tries=1", record_type, name],
            timeout=timeout,
            isolate_home=False,
        )
        if res.returncode != 0 or res.timed_out:
            return []
        return [line.strip().strip('"') for line in res.stdout.splitlines() if line.strip()]
    except (OSError, ToolExecutionError, ValueError):
        return []


def run_dns_hygiene(
    target: ResolvedTarget, *, offline: bool = False, timeout: float = 10.0
) -> ToolExecutionResult:
    """Inspect DNS resolution and defensive email/CA records (SPF, DMARC, CAA)."""
    start = time.monotonic()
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

    host = target.host
    findings: list[Finding] = []
    warnings: list[str] = []
    resolved_ips: list[str] = []

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        resolved_ips = sorted({str(info[4][0]) for info in infos})
    except socket.gaierror as exc:
        warnings.append(f"Resolusi DNS gagal untuk {host}: {exc}")
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=False,
            duration_seconds=round(time.monotonic() - start, 3),
            error_message=f"DNS lookup gagal untuk {host}: {exc}",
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
        for rtype in ("CNAME", "MX", "NS"):
            vals = _query_txt_dig(host, rtype, timeout=min(timeout, 5.0))
            if vals:
                dns_records_summary[rtype] = vals[:10]

        txt_records = _query_txt_dig(host, "TXT", timeout=min(timeout, 6.0))
        if not any("v=spf1" in r.lower() for r in txt_records):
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

        dmarc_records = _query_txt_dig(f"_dmarc.{host}", "TXT", timeout=min(timeout, 6.0))
        if not any("v=dmarc1" in r.lower() for r in dmarc_records):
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

        caa_records = _query_txt_dig(host, "CAA", timeout=min(timeout, 6.0))
        if not caa_records:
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
