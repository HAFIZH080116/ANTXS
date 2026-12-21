"""DNSx, Subfinder, and WAFW00F reconnaissance adapters."""

from __future__ import annotations

import json
from pathlib import Path

from antxs.adapters.base import ToolAdapter, ToolMetadata
from antxs.core.models import (
    Confidence,
    Finding,
    ResolvedTarget,
    ScanProfile,
    Severity,
    TargetType,
    ToolCategory,
)
from antxs.findings.normalizer import create_finding


class DnsxAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="dnsx",
        display_name="DNSx",
        category=ToolCategory.RECON,
        binary="dnsx",
        description="Resolusi dan pemeriksaan record DNS (A, AAAA, CNAME, MX, TXT).",
        supported_targets=(TargetType.DOMAIN,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="jsonl",
        official_source="https://github.com/projectdiscovery/dnsx",
        license_name="MIT",
        version_args=("-version",),
        expected_version_markers=("dnsx",),
        install_hint="sudo apt install dnsx",
    )

    def build_command(
        self,
        binary_path: str,
        target: ResolvedTarget,
        *,
        profile: ScanProfile,
        output_dir: Path,
        rate_limit_rps: float = 2.0,
        offline: bool = False,
    ) -> list[str]:
        input_file = output_dir / "host.txt"
        input_file.write_text((target.host or target.normalized) + "\n", encoding="utf-8")
        return [
            binary_path,
            "-l",
            str(input_file),
            "-a",
            "-aaaa",
            "-cname",
            "-mx",
            "-txt",
            "-json",
            "-silent",
            "-disable-update-check",
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        findings: list[Finding] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = str(item.get("host", target.normalized))
            parts = []
            for key in ("a", "aaaa", "cname", "mx"):
                vals = item.get(key)
                if vals:
                    parts.append(f"{key.upper()}: {', '.join(str(v) for v in vals[:10])}")
            if parts:
                findings.append(
                    create_finding(
                        title="DNS Records Enumerated",
                        affected_asset=host,
                        location=host,
                        discovery_tool=self.metadata.name,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.HIGH,
                        evidence="; ".join(parts),
                        description="DNSx menemukan record DNS aktif untuk domain target.",
                        impact="Observasi inventaris DNS.",
                        remediation="Audit record DNS secara berkala untuk mencegah dangling CNAME/subdomain takeover.",
                    )
                )
        return findings


class SubfinderAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="subfinder",
        display_name="Subfinder",
        category=ToolCategory.RECON,
        binary="subfinder",
        description="Penemuan subdomain pasif (inventarisasi permukaan serangan).",
        supported_targets=(TargetType.DOMAIN,),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="jsonl",
        official_source="https://github.com/projectdiscovery/subfinder",
        license_name="MIT",
        version_args=("-version",),
        expected_version_markers=("subfinder", "current version"),
        install_hint="sudo apt install subfinder",
    )

    def build_command(
        self,
        binary_path: str,
        target: ResolvedTarget,
        *,
        profile: ScanProfile,
        output_dir: Path,
        rate_limit_rps: float = 2.0,
        offline: bool = False,
    ) -> list[str]:
        return [
            binary_path,
            "-d",
            target.host or target.normalized,
            "-silent",
            "-json",
            "-timeout",
            "15",
            "-disable-update-check",
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        hosts: set[str] = set()
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            h = item.get("host")
            if isinstance(h, str) and h:
                hosts.add(h)
        if not hosts:
            return []
        return [
            create_finding(
                title=f"Passive Subdomains Identified ({len(hosts)})",
                affected_asset=target.host or target.normalized,
                location=target.host or target.normalized,
                discovery_tool=self.metadata.name,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.MEDIUM,
                evidence="\n".join(sorted(hosts)[:30]),
                description="Subfinder mengidentifikasi subdomain secara pasif (tanpa brute-force).",
                impact="Membantu inventarisasi aset agar tidak ada subdomain terlupakan.",
                remediation="Verifikasi seluruh subdomain aktif dan nonaktifkan yang tidak terpakai.",
            )
        ]


class Wafw00fAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="wafw00f",
        display_name="WAFW00F",
        category=ToolCategory.RECON,
        binary="wafw00f",
        description="Deteksi keberadaan Web Application Firewall (WAF) secara pasif/aman.",
        supported_targets=(TargetType.DOMAIN, TargetType.URL),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://github.com/EnableSecurity/wafw00f",
        license_name="BSD-3-Clause",
        version_args=("--version",),
        expected_version_markers=("wafw00f",),
        install_hint="sudo apt install wafw00f",
    )

    def build_command(
        self,
        binary_path: str,
        target: ResolvedTarget,
        *,
        profile: ScanProfile,
        output_dir: Path,
        rate_limit_rps: float = 2.0,
        offline: bool = False,
    ) -> list[str]:
        url = (
            target.normalized
            if target.normalized.startswith(("http://", "https://"))
            else f"https://{target.normalized}"
        )
        out_file = output_dir / "waf.json"
        return [binary_path, "-f", "json", "-o", str(out_file), url]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        out_file = output_dir / "waf.json"
        if not out_file.is_file():
            return []
        try:
            data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return []
        if not isinstance(data, list):
            return []
        findings: list[Finding] = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            detected = bool(entry.get("detected"))
            fw = entry.get("firewall") or "None"
            findings.append(
                create_finding(
                    title="WAF Detected" if detected else "No WAF Detected",
                    affected_asset=target.host or target.normalized,
                    location=str(entry.get("url", target.normalized)),
                    discovery_tool=self.metadata.name,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.MEDIUM,
                    evidence=f"detected={detected}, firewall={fw}",
                    description=(
                        f"WAFW00F mendeteksi perlindungan WAF: {fw}."
                        if detected
                        else "WAFW00F tidak mendeteksi signature WAF umum pada target."
                    ),
                    impact="Informasi arsitektur pertahanan lapisan aplikasi.",
                    remediation="Pertimbangkan WAF sebagai pertahanan berlapis (bukan pengganti secure coding).",
                )
            )
        return findings
