"""ToolRegistry and live ToolDetector for built-in engines, external adapters, and policy entries."""

from __future__ import annotations

import shutil

from antxs import __version__
from antxs.adapters.base import ToolAdapter
from antxs.adapters.cloud.scanners import (
    CheckovAdapter,
    KubeBenchAdapter,
    KubescapeAdapter,
)
from antxs.adapters.code.analyzers import (
    BanditAdapter,
    BrakemanAdapter,
    GitleaksAdapter,
    GosecAdapter,
    SemgrepAdapter,
)
from antxs.adapters.dependencies.scanners import (
    ComposerAuditAdapter,
    GrypeAdapter,
    NpmAuditAdapter,
    OsvScannerAdapter,
    PipAuditAdapter,
    SyftAdapter,
    TrivyAdapter,
)
from antxs.adapters.network.tls_tools import SslscanAdapter, TestsslAdapter
from antxs.adapters.recon.httpx_toolkit import HttpxToolkitAdapter
from antxs.adapters.recon.katana import KatanaAdapter
from antxs.adapters.recon.nmap import NmapAdapter
from antxs.adapters.recon.passive_recon import DnsxAdapter, SubfinderAdapter, Wafw00fAdapter
from antxs.adapters.recon.whatweb import WhatWebAdapter
from antxs.adapters.system.lynis import LynisAdapter
from antxs.adapters.web.scanners import NiktoAdapter, NucleiAdapter, ZapBaselineAdapter
from antxs.core.models import ScanProfile, TargetType, ToolCategory, ToolInfo, ToolStatus
from antxs.updates.package_map import query_dpkg_owners_batch, query_dpkg_versions_batch

# Built-in ANTXS pure-Python defensive engines (always available offline!)
BUILTIN_ENGINES: tuple[ToolInfo, ...] = (
    ToolInfo(
        name="antxs-web-passive",
        display_name="ANTXS Web Passive Inspector",
        category=ToolCategory.BUILTIN,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.DOMAIN, TargetType.URL],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Inspeksi pasif HTTP headers, cookies, CORS, redirect scope, metode HTTP, dan error disclosure.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-tls",
        display_name="ANTXS TLS/X.509 Inspector",
        category=ToolCategory.BUILTIN,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.DOMAIN, TargetType.URL],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Audit protokol TLS, validitas sertifikat X.509, kedaluwarsa, algoritma tanda tangan, dan ukuran kunci.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-dns",
        display_name="ANTXS DNS Hygiene Inspector",
        category=ToolCategory.BUILTIN,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.DOMAIN, TargetType.URL],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Resolusi DNS aman dan pemeriksaan postur SPF, DMARC, serta CAA.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-api-engine",
        display_name="ANTXS API Security Engine",
        category=ToolCategory.API,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.API_SCHEMA],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Validasi keamanan OpenAPI 3.x / Swagger 2.0, excessive response schema, inkonsistensi auth, dan JWT metadata.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-code-engine",
        display_name="ANTXS Local Code & Secret Engine",
        category=ToolCategory.CODE,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.LOCAL_PATH],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Deteksi pola secret (teredaksi otomatis), AST Python hygiene, path traversal, file upload, Dockerfile, dan dependensi tak terkunci.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-xss-engine",
        display_name="ANTXS Advanced XSS Engine",
        category=ToolCategory.WEB,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.DOMAIN, TargetType.URL, TargetType.LOCAL_PATH],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Deteksi indikator XSS statis/DOM/framework, konteks HTML pasif, dan pemeriksaan refleksi marker alfanumerik aman berizin.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-injection-engine",
        display_name="ANTXS Injection Indicator Engine",
        category=ToolCategory.WEB,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.DOMAIN, TargetType.URL, TargetType.LOCAL_PATH],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Deteksi statis SQL/ORM/command/SSTI/deserialisasi dan pengungkapan error DB/template pasif tanpa payload eksploitasi.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-cookie-engine",
        display_name="ANTXS Cookie Security Engine",
        category=ToolCategory.WEB,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.DOMAIN, TargetType.URL],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Analisis atribut setiap cookie (Secure, HttpOnly, SameSite, Domain, Path, prefix __Host-/__Secure-, duplikat, kebocoran URL) dengan nilai disamarkan.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-session-engine",
        display_name="ANTXS Session Security Engine",
        category=ToolCategory.WEB,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.DOMAIN, TargetType.URL, TargetType.LOCAL_PATH],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Pemeriksaan kebijakan siklus hidup sesi, rotasi, kedaluwarsa, dan konfigurasi cookie sesi tanpa menyentuh sesi nyata.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-auth-engine",
        display_name="ANTXS Authentication Security Engine",
        category=ToolCategory.WEB,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.DOMAIN, TargetType.URL, TargetType.LOCAL_PATH],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Audit konfigurasi autentikasi, JWT verify/alg, hashing kata sandi, token reset, dan header terkait tanpa brute-force.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-access-control-engine",
        display_name="ANTXS Access Control Engine",
        category=ToolCategory.CODE,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.LOCAL_PATH],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Deteksi statis indikator IDOR/BOLA/BFLA, route admin tanpa guard terlihat, dan mass assignment.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-request-security-engine",
        display_name="ANTXS CSRF & Headers Engine",
        category=ToolCategory.WEB,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.DOMAIN, TargetType.URL, TargetType.LOCAL_PATH],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Audit indikator CSRF form/konfigurasi, CORS, directive CSP, kekuatan HSTS, dan Cache-Control tanpa request pengubah state.",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
    ToolInfo(
        name="antxs-ssrf-engine",
        display_name="ANTXS SSRF Indicator Engine",
        category=ToolCategory.CODE,
        version=__version__,
        version_status="verified",
        version_source="builtin",
        version_verified=True,
        status=ToolStatus.BUILTIN,
        supported_targets=[TargetType.LOCAL_PATH],
        supported_profiles=[
            ScanProfile.QUICK,
            ScanProfile.STANDARD,
            ScanProfile.ADVANCED,
            ScanProfile.DEEP,
        ],
        description="Analisis statis panggilan HTTP keluar dinamis tanpa allowlist/blokir IP internal serta referensi metadata cloud (tanpa callback eksternal).",
        output_format="internal",
        official_source="ANTXS Built-in Engine",
        license_name="MIT",
        is_builtin=True,
    ),
)

# Transparently cataloged tools intentionally excluded from automated execution for safety
POLICY_EXCLUDED_TOOLS: tuple[tuple[str, str, ToolCategory, str], ...] = (
    (
        "sqlmap",
        "SQLMap",
        ToolCategory.WEB,
        "Dinonaktifkan dari eksekusi otomatis: alat eksploitasi/ekstraksi basis data aktif di luar profil aman default.",
    ),
    (
        "commix",
        "Commix",
        ToolCategory.WEB,
        "Dinonaktifkan dari eksekusi otomatis: alat eksploitasi command injection aktif.",
    ),
    (
        "dalfox",
        "Dalfox",
        ToolCategory.WEB,
        "Dinonaktifkan dari eksekusi otomatis: pengujian XSS aktif hanya boleh dijalankan manual di staging berizin.",
    ),
    (
        "xsstrike",
        "XSStrike",
        ToolCategory.WEB,
        "Dinonaktifkan dari eksekusi otomatis: pengujian injeksi XSS aktif.",
    ),
    (
        "ffuf",
        "FFUF",
        ToolCategory.WEB,
        "Dinonaktifkan dari eksekusi otomatis: fuzzing/brute-force direktori berpotensi menimbulkan beban tinggi.",
    ),
    (
        "feroxbuster",
        "Feroxbuster",
        ToolCategory.WEB,
        "Dinonaktifkan dari eksekusi otomatis: brute-force konten web tidak dijalankan otomatis.",
    ),
    (
        "gobuster",
        "Gobuster",
        ToolCategory.WEB,
        "Dinonaktifkan dari eksekusi otomatis: enumerasi brute-force tidak diaktifkan default.",
    ),
    (
        "masscan",
        "Masscan",
        ToolCategory.RECON,
        "Dinonaktifkan dari eksekusi otomatis: pemindaian berkecepatan sangat tinggi berisiko mengganggu jaringan.",
    ),
    (
        "rustscan",
        "RustScan",
        ToolCategory.RECON,
        "Dinonaktifkan dari eksekusi otomatis: gunakan Nmap profil TCP aman sebagai pengganti default.",
    ),
    (
        "naabu",
        "Naabu",
        ToolCategory.RECON,
        "Dinonaktifkan dari eksekusi otomatis: pemindaian port agresif tidak diaktifkan default.",
    ),
    (
        "amass",
        "Amass",
        ToolCategory.RECON,
        "Tidak dijalankan otomatis (durasi panjang/mode aktif); Subfinder pasif tersedia sebagai alternatif ringan.",
    ),
)

# Extended module extension points (documented honestly as stubs ready for future plugins)
EXTENDED_MODULE_STUBS: tuple[tuple[str, str, ToolCategory, str], ...] = (
    (
        "prowler",
        "Prowler (Cloud Audit)",
        ToolCategory.CLOUD,
        "Membutuhkan konfigurasi akun cloud read-only eksplisit; siap diintegrasikan sebagai ekstensi.",
    ),
    (
        "schemathesis",
        "Schemathesis (API Fuzzing)",
        ToolCategory.API,
        "Membutuhkan otorisasi staging API eksplisit; belum diaktifkan pada eksekusi otomatis.",
    ),
    (
        "ext-mobile",
        "Extended Module: Mobile Security",
        ToolCategory.EXTENDED,
        "Antarmuka ekstensi modular siap untuk plugin analisis APK/IPA statis lokal.",
    ),
    (
        "ext-wireless",
        "Extended Module: Wireless Assessment",
        ToolCategory.EXTENDED,
        "Antarmuka ekstensi modular (audit defensif lokal saja; tanpa serangan aktif).",
    ),
    (
        "ext-forensics",
        "Extended Module: Digital Forensics",
        ToolCategory.EXTENDED,
        "Antarmuka ekstensi modular untuk integrasi artefak forensik lokal.",
    ),
    (
        "ext-reverse",
        "Extended Module: Reverse Engineering",
        ToolCategory.EXTENDED,
        "Antarmuka ekstensi modular untuk analisis biner defensif offline.",
    ),
    (
        "ext-malware",
        "Extended Module: Malware Analysis",
        ToolCategory.EXTENDED,
        "Antarmuka ekstensi modular untuk sandbox/YARA statis terisolasi.",
    ),
    (
        "ext-password-audit",
        "Extended Module: Password Policy Audit",
        ToolCategory.EXTENDED,
        "Antarmuka ekstensi modular untuk audit kebijakan kata sandi (tanpa brute-force otomatis).",
    ),
)


class ToolRegistry:
    """Central registry of built-in engines, external adapters, policy exclusions, and extensions."""

    def __init__(self, *, load_defaults: bool = True) -> None:
        self._adapters: dict[str, ToolAdapter] = {}
        if load_defaults:
            self._register_default_adapters()

    def _register_default_adapters(self) -> None:
        defaults: tuple[ToolAdapter, ...] = (
            # Recon
            NmapAdapter(),
            WhatWebAdapter(),
            HttpxToolkitAdapter(),
            KatanaAdapter(),
            DnsxAdapter(),
            SubfinderAdapter(),
            Wafw00fAdapter(),
            # Web
            NucleiAdapter(),
            NiktoAdapter(),
            ZapBaselineAdapter(),
            # Network / TLS
            SslscanAdapter(),
            TestsslAdapter(),
            # Code & Secrets
            SemgrepAdapter(),
            BanditAdapter(),
            GosecAdapter(),
            BrakemanAdapter(),
            GitleaksAdapter(),
            # Dependencies & Supply Chain
            TrivyAdapter(),
            SyftAdapter(),
            OsvScannerAdapter(),
            GrypeAdapter(),
            PipAuditAdapter(),
            NpmAuditAdapter(),
            ComposerAuditAdapter(),
            # Cloud & System
            CheckovAdapter(),
            KubescapeAdapter(),
            KubeBenchAdapter(),
            LynisAdapter(),
        )
        for adapter in defaults:
            self.register_adapter(adapter)

    def register_adapter(self, adapter: ToolAdapter) -> None:
        """Register or replace an independent ToolAdapter without modifying core."""
        self._adapters[adapter.metadata.name] = adapter

    def get_adapter(self, name: str) -> ToolAdapter | None:
        return self._adapters.get(name)

    def list_adapters(self) -> list[ToolAdapter]:
        return list(self._adapters.values())

    def detect_all(self, *, include_stubs: bool = True) -> list[ToolInfo]:
        """Return live status of all built-in engines, adapters, policy entries, and stubs."""
        results: list[ToolInfo] = list(BUILTIN_ENGINES)
        bin_paths = [p for a in self._adapters.values() if (p := a.find_binary())]
        dpkg_owners = query_dpkg_owners_batch(bin_paths)
        dpkg_versions = query_dpkg_versions_batch(list(dpkg_owners.values()))
        for adapter in self._adapters.values():
            results.append(adapter.detect(dpkg_owners=dpkg_owners, dpkg_versions=dpkg_versions))

        if include_stubs:
            for name, display, cat, reason in POLICY_EXCLUDED_TOOLS:
                binary_path = shutil.which(name)
                results.append(
                    ToolInfo(
                        name=name,
                        display_name=display,
                        category=cat,
                        binary=name,
                        binary_path=binary_path,
                        status=ToolStatus.EXCLUDED_POLICY,
                        description=reason,
                        status_reason=reason,
                    )
                )
            for name, display, cat, reason in EXTENDED_MODULE_STUBS:
                results.append(
                    ToolInfo(
                        name=name,
                        display_name=display,
                        category=cat,
                        status=ToolStatus.EXTENDED_STUB,
                        description=reason,
                        status_reason=reason,
                    )
                )
        return results

    def get_tool_info(self, name: str) -> ToolInfo | None:
        needle = name.strip().lower()
        for info in self.detect_all(include_stubs=True):
            if info.name.lower() == needle:
                return info
        return None
