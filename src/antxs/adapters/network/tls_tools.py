"""SSLScan and testssl.sh adapters for TLS configuration inspection."""

from __future__ import annotations

import json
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
    VerificationStatus,
)
from antxs.findings.normalizer import create_finding, map_severity_string

MAX_XML_BYTES = 5 * 1024 * 1024  # 5 MiB safety cap for scanner XML output
_DEPRECATED_SSLSCAN_PROTOCOLS = frozenset({"SSL 2", "SSL 3", "TLS 1.0", "TLS 1.1"})
_DEPRECATED_TESTSSL_IDS = frozenset({"sslv2", "sslv3", "tls1", "tls1_0", "tls1_1"})


class SslscanAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="sslscan",
        display_name="SSLScan",
        category=ToolCategory.NETWORK,
        binary="sslscan",
        description="Analisis protokol TLS/SSL, cipher suite, dan konfigurasi sertifikat.",
        supported_targets=(TargetType.DOMAIN, TargetType.URL, TargetType.IP),
        supported_profiles=(ScanProfile.QUICK, ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="xml",
        official_source="https://github.com/rbsec/sslscan",
        license_name="GPL-3.0",
        version_args=("--version",),
        expected_version_markers=("openssl", "."),
        install_hint="sudo apt install sslscan",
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
        host = target.host or target.normalized
        port = target.port or 443
        return [binary_path, "--no-colour", "--xml=-", f"{host}:{port}"]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        xml_start = stdout.find("<?xml")
        if xml_start < 0:
            return []
        xml_payload = stdout[xml_start:]
        if len(xml_payload.encode("utf-8", errors="replace")) > MAX_XML_BYTES:
            return []
        try:
            root = ET.fromstring(
                xml_payload,
                forbid_dtd=True,
                forbid_entities=True,
                forbid_external=True,
            )
        except (ET.ParseError, DefusedXmlException):
            return []

        findings: list[Finding] = []
        host = target.host or target.normalized
        port = target.port or 443
        for proto in root.findall(".//protocol"):
            enabled_raw = proto.get("enabled", "")
            enabled = enabled_raw == "1"
            p_type_raw = proto.get("type", "")
            p_type = p_type_raw.strip().upper()
            p_ver = proto.get("version", "").strip()
            label = f"{p_type} {p_ver}".strip()
            if enabled and label in _DEPRECATED_SSLSCAN_PROTOCOLS:
                findings.append(
                    create_finding(
                        title=f"Deprecated Protocol Enabled ({label})",
                        category="tls",
                        detection_method="sslscan_xml_protocol",
                        affected_asset=host,
                        location=f"{host}:{port}",
                        discovery_tool=self.metadata.name,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        verification_status=VerificationStatus.SUSPECTED,
                        evidence=(
                            f"sslscan XML protocol type={p_type_raw} version={p_ver} "
                            f"enabled={enabled_raw} pada {host}:{port}."
                        ),
                        description=f"Server mengizinkan negosiasi protokol usang {label}.",
                        impact="Rentan terhadap serangan downgrade dan kelemahan kriptografi lama.",
                        remediation="Nonaktifkan SSLv2/SSLv3/TLS 1.0/TLS 1.1 dan gunakan hanya TLS 1.2/1.3.",
                        cwe_ids=["CWE-326", "CWE-327"],
                        raw_metadata={
                            "scanner": self.metadata.name,
                            "protocol_type": p_type,
                            "protocol_version": p_ver,
                            "enabled": enabled,
                            "port": port,
                        },
                    )
                )
        for cipher in root.findall(".//cipher"):
            strength = cipher.get("strength", "")
            if strength == "weak":
                c_name = cipher.get("cipher", "unknown")
                bits_raw = cipher.get("bits")
                meta: dict[str, object] = {
                    "scanner": self.metadata.name,
                    "cipher": c_name,
                    "strength": strength,
                    "port": port,
                }
                if bits_raw is not None and bits_raw.strip():
                    meta["bits"] = int(bits_raw) if bits_raw.strip().isdigit() else bits_raw.strip()
                evidence_parts = [f"cipher={c_name}", f"strength={strength}"]
                if bits_raw is not None and bits_raw.strip():
                    evidence_parts.append(f"bits={bits_raw.strip()}")
                findings.append(
                    create_finding(
                        title=f"Weak TLS Cipher Suite Supported ({c_name})",
                        category="tls",
                        detection_method="sslscan_xml_cipher",
                        affected_asset=host,
                        location=f"{host}:{port}",
                        discovery_tool=self.metadata.name,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        verification_status=VerificationStatus.SUSPECTED,
                        evidence=" ".join(evidence_parts),
                        description="Server masih menerima cipher suite berkekuatan lemah.",
                        impact="Menurunkan kekuatan kerahasiaan komunikasi terenkripsi.",
                        remediation="Gunakan cipher suite AEAD modern (AES-GCM, ChaCha20-Poly1305).",
                        cwe_ids=["CWE-327"],
                        raw_metadata=meta,
                    )
                )
        return findings


class TestsslAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="testssl",
        display_name="testssl.sh",
        category=ToolCategory.NETWORK,
        binary="testssl",
        alternate_binaries=("testssl.sh",),
        description="Audit mendalam SSL/TLS, cipher, HSTS, dan kerentanan protokol kriptografi.",
        supported_targets=(TargetType.DOMAIN, TargetType.URL, TargetType.IP),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://testssl.sh/",
        license_name="GPL-2.0",
        version_args=("--version",),
        expected_version_markers=("testssl",),
        install_hint="sudo apt install testssl.sh",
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
        out_json = output_dir / "testssl.json"
        host = target.host or target.normalized
        port = target.port or 443
        return [
            binary_path,
            "--quiet",
            "--fast",
            "--warnings",
            "off",
            "--jsonfile",
            str(out_json),
            f"{host}:{port}",
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        out_json = output_dir / "testssl.json"
        if not out_json.is_file():
            return []
        try:
            data = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return []
        if not isinstance(data, list):
            return []
        findings: list[Finding] = []
        host = target.host or target.normalized
        port = target.port or 443
        for entry in data:
            if not isinstance(entry, dict):
                continue
            check_id = str(entry.get("id", "finding")).strip()
            check_id_low = check_id.lower()
            sev_raw = str(entry.get("severity", "OK")).strip().upper()
            finding_text = str(entry.get("finding", "") or "").strip()
            finding_low = finding_text.lower()

            # Ignore non-vulnerability scan statuses (WARN/FATAL indicate scan issues).
            if sev_raw in {"OK", "INFO", "WARN", "FATAL"}:
                continue

            # Interpret (id, finding) pair instead of severity alone.
            if check_id_low in _DEPRECATED_TESTSSL_IDS:
                if "not offered" in finding_low or "offered" not in finding_low:
                    continue
            elif finding_low.startswith(("not offered", "not vulnerable")):
                continue

            sev = map_severity_string(sev_raw)
            if sev == Severity.INFORMATIONAL:
                continue
            cwe_str = str(entry.get("cwe", "") or "")
            cwes = [c.strip() for c in cwe_str.split() if c.strip().upper().startswith("CWE-")]
            cves_str = str(entry.get("cve", "") or "")
            cves = [c.strip() for c in cves_str.split() if c.strip().upper().startswith("CVE-")]
            findings.append(
                create_finding(
                    title=f"TLS Check: {check_id}",
                    category="tls",
                    detection_method="testssl_json_check",
                    affected_asset=host,
                    location=f"{host}:{port}",
                    discovery_tool=self.metadata.name,
                    severity=sev,
                    confidence=Confidence.HIGH,
                    verification_status=VerificationStatus.SUSPECTED,
                    evidence=f"id={check_id} severity={sev_raw} finding={finding_text}",
                    description=f"testssl.sh melaporkan masalah pada pemeriksaan '{check_id}'.",
                    impact="Konfigurasi TLS yang lemah dapat melemahkan kerahasiaan atau integritas data.",
                    remediation="Perketat protokol ke TLS 1.2/1.3 dan nonaktifkan cipher lemah.",
                    cwe_ids=cwes,
                    cve_ids=cves,
                    raw_metadata={
                        "id": check_id,
                        "severity": sev_raw,
                        "finding": finding_text,
                        "port": port,
                    },
                )
            )
        return findings
