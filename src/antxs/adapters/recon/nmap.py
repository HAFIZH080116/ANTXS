"""Nmap safe discovery adapter (TCP connect + version light, XML output)."""

from __future__ import annotations

from pathlib import Path

from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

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

MAX_XML_BYTES = 5 * 1024 * 1024  # 5 MiB safety cap for scanner XML output

_RISKY_PORTS = {
    21: ("FTP", Severity.MEDIUM),
    23: ("Telnet", Severity.HIGH),
    445: ("SMB", Severity.MEDIUM),
    3306: ("MySQL", Severity.MEDIUM),
    3389: ("RDP", Severity.MEDIUM),
    5432: ("PostgreSQL", Severity.MEDIUM),
    6379: ("Redis", Severity.HIGH),
    27017: ("MongoDB", Severity.HIGH),
}


class NmapAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="nmap",
        display_name="Nmap",
        category=ToolCategory.RECON,
        binary="nmap",
        description="Pemindaian port dan deteksi layanan jaringan (profil aman non-intrusif).",
        supported_targets=(TargetType.DOMAIN, TargetType.IP, TargetType.CIDR),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="xml",
        official_source="https://nmap.org/",
        license_name="NPSL",
        version_args=("--version",),
        expected_version_markers=("nmap version",),
        install_hint="sudo apt install nmap",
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
        xml_out = output_dir / "nmap.xml"
        cmd = [
            binary_path,
            "-sT",  # Non-root TCP connect scan
            "-Pn",
            "--open",
            "--max-retries",
            "1",
            "-T3",
        ]
        if profile == ScanProfile.DEEP:
            cmd.extend(["-sV", "--version-light", "--top-ports", "200"])
        else:
            cmd.extend(["--top-ports", "50"])
        cmd.extend(["-oX", str(xml_out), "--", target.host or target.normalized])
        return cmd

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        xml_file = output_dir / "nmap.xml"
        if not xml_file.is_file():
            return []
        try:
            if xml_file.stat().st_size > MAX_XML_BYTES:
                return []
            xml_text = xml_file.read_text(encoding="utf-8", errors="replace")
            root = ET.fromstring(
                xml_text,
                forbid_dtd=True,
                forbid_entities=True,
                forbid_external=True,
            )
        except (OSError, ET.ParseError, DefusedXmlException):
            return []

        findings: list[Finding] = []
        for host_el in root.findall("host"):
            addr_el = host_el.find("address")
            addr = (
                addr_el.get("addr", target.normalized) if addr_el is not None else target.normalized
            )
            ports_el = host_el.find("ports")
            if ports_el is None:
                continue
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                port_id_str = port_el.get("portid", "0")
                if not port_id_str.isdigit():
                    continue
                port_id = int(port_id_str)
                proto = port_el.get("protocol", "tcp")
                svc_el = port_el.find("service")
                svc_name = svc_el.get("name", "unknown") if svc_el is not None else "unknown"
                product = svc_el.get("product", "") if svc_el is not None else ""
                version = svc_el.get("version", "") if svc_el is not None else ""
                svc_desc = " ".join(p for p in (svc_name, product, version) if p)

                risk_info = _RISKY_PORTS.get(port_id)
                severity = risk_info[1] if risk_info else Severity.INFORMATIONAL
                title = (
                    f"Exposed Sensitive Service Port ({port_id}/{proto} - {risk_info[0]})"
                    if risk_info
                    else f"Open Network Port Observed ({port_id}/{proto})"
                )
                findings.append(
                    create_finding(
                        title=title,
                        affected_asset=addr,
                        location=f"{addr}:{port_id}/{proto}",
                        discovery_tool=self.metadata.name,
                        severity=severity,
                        confidence=Confidence.HIGH,
                        evidence=f"port={port_id}/{proto} state=open service={svc_desc}",
                        description=f"Port jaringan {port_id}/{proto} ({svc_desc}) terdeteksi terbuka.",
                        impact=(
                            "Layanan sensitif yang terbuka meningkatkan risiko akses tidak sah bila terekspos ke jaringan publik."
                            if risk_info
                            else "Observasi inventaris permukaan jaringan."
                        ),
                        remediation="Batasi akses dengan firewall/allowlist atau tutup layanan bila tidak diperlukan.",
                        cwe_ids=["CWE-200"] if risk_info else [],
                    )
                )
        return findings
