"""Nuclei, Nikto, and OWASP ZAP safe defensive adapters."""

from __future__ import annotations

import json
import shutil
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
from antxs.findings.normalizer import create_finding, map_severity_string


class NucleiAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="nuclei",
        display_name="Nuclei",
        category=ToolCategory.WEB,
        binary="nuclei",
        description="Pemindaian template kerentanan dan miskonfigurasi (mengecualikan template intrusif/DoS/exploit).",
        supported_targets=(TargetType.DOMAIN, TargetType.URL),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="jsonl",
        official_source="https://github.com/projectdiscovery/nuclei",
        license_name="MIT",
        version_args=("-version",),
        expected_version_markers=("nuclei", "engine version"),
        install_hint="sudo apt install nuclei",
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
        cmd = [
            binary_path,
            "-u",
            url,
            "-jsonl",
            "-silent",
            "-no-color",
            "-disable-update-check",
            "-etags",
            "dos,brute-force,fuzz,intrusive,exploit,sqli,rce",
            "-rl",
            str(max(1, int(rate_limit_rps))),
            "-timeout",
            "10",
        ]
        if profile == ScanProfile.STANDARD:
            cmd.extend(["-tags", "misconfig,exposure,tech,ssl,headers"])
        return cmd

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
            info = item.get("info") or {}
            cls = info.get("classification") or {}
            name = str(info.get("name") or item.get("template-id") or "Nuclei Finding")
            sev = map_severity_string(info.get("severity"))
            cves = cls.get("cve-id") or []
            cwes = cls.get("cwe-id") or []
            if isinstance(cves, str):
                cves = [cves]
            if isinstance(cwes, str):
                cwes = [cwes]
            cvss_raw = cls.get("cvss-score")
            cvss_val = float(cvss_raw) if isinstance(cvss_raw, (int, float)) else None
            refs = info.get("reference") or []
            if isinstance(refs, str):
                refs = [refs]
            findings.append(
                create_finding(
                    title=name,
                    affected_asset=target.host or target.normalized,
                    location=str(item.get("matched-at") or item.get("host") or target.normalized),
                    discovery_tool=self.metadata.name,
                    severity=sev,
                    confidence=Confidence.MEDIUM,
                    evidence=f"template={item.get('template-id', '-')} matcher={item.get('matcher-name', '-')}",
                    description=str(
                        info.get("description")
                        or f"Temuan terdeteksi oleh template Nuclei {item.get('template-id', '')}."
                    ),
                    impact="Tinjau temuan pada konteks aplikasi untuk memastikan dampak aktual.",
                    remediation=str(
                        info.get("remediation")
                        or "Terapkan konfigurasi aman atau patch resmi sesuai referensi vendor."
                    ),
                    cve_ids=[str(c) for c in cves],
                    cwe_ids=[str(c) for c in cwes],
                    cvss_score=cvss_val,
                    cvss_source="nuclei-template" if cvss_val is not None else None,
                    references=[str(r) for r in refs[:10]],
                )
            )
        return findings


class NiktoAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="nikto",
        display_name="Nikto",
        category=ToolCategory.WEB,
        binary="nikto",
        description="Pemeriksaan konfigurasi web server (mode aman, tanpa DoS/intrusif).",
        supported_targets=(TargetType.DOMAIN, TargetType.URL),
        supported_profiles=(ScanProfile.DEEP,),
        output_format="json",
        official_source="https://github.com/sullo/nikto",
        license_name="GPL-2.0",
        version_args=("-Version",),
        expected_version_markers=("nikto",),
        install_hint="sudo apt install nikto",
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
        out_file = output_dir / "nikto.json"
        return [
            binary_path,
            "-h",
            url,
            "-Tuning",
            "12b",  # Interesting files, misconfiguration, software identification (no DoS/injection)
            "-Format",
            "json",
            "-o",
            str(out_file),
            "-ask",
            "no",
            "-nointeractive",
            "-maxtime",
            "45s",
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        out_file = output_dir / "nikto.json"
        if not out_file.is_file():
            return []
        try:
            data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return []
        items = data if isinstance(data, list) else [data]
        findings: list[Finding] = []
        for host_obj in items:
            if not isinstance(host_obj, dict):
                continue
            for vuln in host_obj.get("vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                msg = str(vuln.get("msg") or "Nikto Web Server Observation")
                uri = str(vuln.get("url") or "/")
                findings.append(
                    create_finding(
                        title=msg[:160],
                        affected_asset=target.host or target.normalized,
                        location=f"{target.normalized.rstrip('/')}{uri}"
                        if uri.startswith("/")
                        else uri,
                        discovery_tool=self.metadata.name,
                        severity=Severity.LOW,
                        confidence=Confidence.LOW,
                        evidence=f"nikto_id={vuln.get('id', '-')} method={vuln.get('method', 'GET')}",
                        description=msg,
                        impact="Temuan Nikto perlu diverifikasi manual untuk menyingkirkan false positive.",
                        remediation="Periksa konfigurasi web server dan tutup berkas/header yang tidak diperlukan.",
                        cwe_ids=["CWE-200"],
                    )
                )
        return findings


class ZapBaselineAdapter(ToolAdapter):
    metadata = ToolMetadata(
        name="owasp-zap",
        display_name="OWASP ZAP (Baseline)",
        category=ToolCategory.WEB,
        binary="zap-baseline.py",
        alternate_binaries=("zaproxy", "zap.sh"),
        description="Pemindaian pasif/baseline OWASP ZAP untuk konfigurasi dan peringatan web.",
        supported_targets=(TargetType.DOMAIN, TargetType.URL),
        supported_profiles=(ScanProfile.STANDARD, ScanProfile.DEEP),
        output_format="json",
        official_source="https://www.zaproxy.org/",
        license_name="Apache-2.0",
        version_args=("-version",),
        expected_version_markers=("zap", "java"),
        install_hint="sudo apt install zaproxy",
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
        out_json = output_dir / "zap.json"
        if Path(binary_path).name == "zap-baseline.py":
            return [binary_path, "-t", url, "-J", str(out_json), "-m", "1", "-I"]
        # Fallback for zaproxy binary quick passive run
        return [
            binary_path,
            "-cmd",
            "-quickurl",
            url,
            "-quickout",
            str(out_json),
            "-quickprogress",
        ]

    def parse_output(
        self, stdout: str, stderr: str, *, target: ResolvedTarget, output_dir: Path
    ) -> list[Finding]:
        out_json = output_dir / "zap.json"
        if not out_json.is_file():
            return []
        try:
            data = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return []
        findings: list[Finding] = []
        for site in data.get("site") or []:
            if not isinstance(site, dict):
                continue
            for alert in site.get("alerts") or []:
                if not isinstance(alert, dict):
                    continue
                risk_code = str(alert.get("riskcode", "0"))
                sev = map_severity_string(risk_code)
                cwe_id = alert.get("cweid")
                cwes = (
                    [f"CWE-{cwe_id}"]
                    if cwe_id and str(cwe_id).isdigit() and int(cwe_id) > 0
                    else []
                )
                conf_code = str(alert.get("confidence", "2"))
                confidence = (
                    Confidence.HIGH
                    if conf_code == "3"
                    else (Confidence.MEDIUM if conf_code == "2" else Confidence.LOW)
                )
                instances = alert.get("instances") or []
                first_uri = (
                    instances[0].get("uri", target.normalized) if instances else target.normalized
                )
                findings.append(
                    create_finding(
                        title=str(alert.get("name") or alert.get("alert") or "ZAP Alert"),
                        affected_asset=target.host or target.normalized,
                        location=str(first_uri),
                        discovery_tool=self.metadata.name,
                        severity=sev,
                        confidence=confidence,
                        evidence=f"pluginid={alert.get('pluginid', '-')}, instances={len(instances)}",
                        description=str(
                            alert.get("desc") or "Peringatan keamanan terdeteksi oleh OWASP ZAP."
                        ),
                        impact="Dampak bergantung pada konteks otorisasi dan eksposur endpoint terkait.",
                        remediation=str(
                            alert.get("solution") or "Terapkan mitigasi sesuai panduan OWASP."
                        ),
                        cwe_ids=cwes,
                    )
                )
        return findings


def is_zap_baseline_script_available() -> bool:
    return shutil.which("zap-baseline.py") is not None
