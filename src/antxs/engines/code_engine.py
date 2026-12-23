"""Built-in privacy-safe local source code, secret pattern, and Dockerfile hygiene engine."""

from __future__ import annotations

import ast
import os
import re
import threading
import time
from pathlib import Path

from antxs.core.exceptions import ScanCancelledError
from antxs.core.models import (
    Confidence,
    Finding,
    ResolvedTarget,
    Severity,
    ToolExecutionResult,
    VerificationStatus,
)
from antxs.engines.base_engine import detect_language_tag
from antxs.findings.normalizer import create_finding
from antxs.security.privacy import is_ignored_scan_dir, is_sensitive_path

TOOL_NAME = "antxs-code-engine"

_EXTRA_CODE_RULES: tuple[
    tuple[str, str, str, re.Pattern[str], Severity, str, str, list[str], frozenset[str]], ...
] = (
    (
        "Potential Path Traversal Pattern",
        "code",
        "path_traversal",
        re.compile(
            r"""(?i)(?:send_file\s*\(\s*(?:request\.|f["'])|sendFile\s*\(\s*req\.|readFile(?:Sync)?\s*\(\s*[^"')]*(?:req\.|params)|include(?:_once)?\s*\(\s*\$_(?:GET|POST|REQUEST))"""
        ),
        Severity.HIGH,
        "Operasi akses/pengiriman file tampak menerima jalur dinamis dari input permintaan.",
        "Normalisasi path dengan `resolve()`, verifikasi berada di dalam direktori dasar yang diizinkan, dan gunakan allowlist nama file.",
        ["CWE-22"],
        frozenset({"python", "javascript", "typescript", "php"}),
    ),
    (
        "Potential Unsafe File Upload Handling",
        "code",
        "file_upload",
        re.compile(r"""(?i)(?:\.save\s*\([^)]*\.filename\b|move_uploaded_file\s*\(\s*\$_FILES)"""),
        Severity.MEDIUM,
        "Penanganan upload file tampak menyimpan file menggunakan nama asli pengguna tanpa validasi terlihat.",
        "Ganti nama file dengan UUID, validasi ekstensi dan tipe MIME dengan allowlist, batasi ukuran, dan simpan di luar web root.",
        ["CWE-434", "CWE-22"],
        frozenset({"python", "php"}),
    ),
    (
        "Insecure Debug / Permissive Host Default",
        "code",
        "weak_default",
        re.compile(
            r"""(?i)(?:\bDEBUG\s*=\s*True\b|\bALLOWED_HOSTS\s*=\s*\[\s*["']\*["']\s*\]|app\.run\([^)]*debug\s*=\s*True)"""
        ),
        Severity.MEDIUM,
        "Konfigurasi memuat default lemah (mode debug aktif atau ALLOWED_HOSTS wildcard).",
        "Nonaktifkan mode debug pada produksi dan batasi ALLOWED_HOSTS ke domain resmi.",
        ["CWE-489", "CWE-16"],
        frozenset({"python"}),
    ),
)

_MAX_FILE_BYTES = 1024 * 1024  # 1 MiB per file
_MAX_FILES = 2000

_SCANNABLE_SUFFIXES = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".php",
    ".rb",
    ".go",
    ".java",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".txt",
    ".sh",
}

# Secret detection patterns (matched text is NEVER stored verbatim!)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], Severity], ...] = (
    ("AWS Access Key ID Pattern", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), Severity.HIGH),
    (
        "GitHub Token Pattern",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
        Severity.HIGH,
    ),
    (
        "GitLab Personal Access Token Pattern",
        re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
        Severity.HIGH,
    ),
    ("Slack Token Pattern", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), Severity.HIGH),
    (
        "Embedded Private Key Block",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
    (
        "Hardcoded Credential Assignment",
        re.compile(
            r"""(?i)\b(?:password|passwd|client_secret|api[_-]?key|access[_-]?token)\s*[:=]\s*["']([^"'\s]{10,})["']"""
        ),
        Severity.MEDIUM,
    ),
)

_DUMMY_VALUE_HINTS = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "dummy",
    "redacted",
    "test_only",
    "xxxx",
    "todo",
    "<your",
    "${",
)


def _looks_like_placeholder(text: str) -> bool:
    low = text.lower()
    return any(hint in low for hint in _DUMMY_VALUE_HINTS)


def _scan_python_ast(path: Path, source: str, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel = str(path.relative_to(root)) if root != path else path.name
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 0)
        loc = f"{rel}:{lineno}"

        # Identify call name cleanly
        call_name = ""
        if isinstance(node.func, ast.Name):
            call_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            parent = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            call_name = f"{parent}.{node.func.attr}" if parent else node.func.attr

        # subprocess.*(..., shell=True)
        if call_name.startswith("subprocess.") or call_name in {
            "Popen",
            "run",
            "call",
            "check_output",
            "check_call",
        }:
            for kw in node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    findings.append(
                        create_finding(
                            title="Subprocess Invoked With shell=True",
                            category="code",
                            context="python_subprocess_shell",
                            detection_method="ast_python",
                            affected_asset=root.name,
                            location=loc,
                            discovery_tool=TOOL_NAME,
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            evidence=f"{call_name}(..., shell=True) pada baris {lineno}",
                            description="Pemanggilan subprocess menggunakan `shell=True`.",
                            impact="Berisiko command injection jika menerima input yang tidak divalidasi.",
                            remediation="Gunakan daftar argumen (list) dengan `shell=False`.",
                            cwe_ids=["CWE-78"],
                        )
                    )

        # eval / exec
        if call_name in {"eval", "exec"}:
            findings.append(
                create_finding(
                    title=f"Dynamic Code Execution ({call_name})",
                    affected_asset=root.name,
                    location=loc,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    evidence=f"Pemanggilan `{call_name}()` pada baris {lineno}",
                    description=f"Fungsi `{call_name}()` mengeksekusi string sebagai kode Python.",
                    impact="Jika input dapat dipengaruhi pengguna, dapat menyebabkan eksekusi kode arbitrer.",
                    remediation="Ganti dengan parser aman seperti `ast.literal_eval()` atau pemetaan eksplisit.",
                    cwe_ids=["CWE-94"],
                )
            )

        # pickle.loads / pickle.load
        if call_name in {"pickle.load", "pickle.loads"}:
            findings.append(
                create_finding(
                    title=f"Unsafe Deserialization ({call_name})",
                    affected_asset=root.name,
                    location=loc,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    evidence=f"Pemanggilan `{call_name}()` pada baris {lineno}",
                    description="Deserialisasi menggunakan `pickle` pada data tidak tepercaya tidak aman.",
                    impact="Berisiko remote code execution saat memproses data yang dimanipulasi.",
                    remediation="Gunakan format aman seperti JSON atau Pydantic model.",
                    cwe_ids=["CWE-502"],
                )
            )

        # yaml.load without SafeLoader
        if call_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader"
                and isinstance(kw.value, (ast.Attribute, ast.Name))
                and "Safe"
                in (kw.value.attr if isinstance(kw.value, ast.Attribute) else kw.value.id)
                for kw in node.keywords
            )
            if not has_safe_loader:
                findings.append(
                    create_finding(
                        title="Insecure YAML Deserialization (yaml.load)",
                        affected_asset=root.name,
                        location=loc,
                        discovery_tool=TOOL_NAME,
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        evidence=f"yaml.load() tanpa SafeLoader pada baris {lineno}",
                        description="Pemanggilan `yaml.load()` tanpa SafeLoader berpotensi mengeksekusi objek berbahaya.",
                        impact="Risiko deserialisasi objek arbitrer dari file YAML eksternal.",
                        remediation="Gunakan `yaml.safe_load()` atau `Loader=yaml.SafeLoader`.",
                        cwe_ids=["CWE-502"],
                    )
                )

        # verify=False disabling TLS cert validation
        if call_name.startswith(("requests.", "httpx.")) or call_name in {
            "get",
            "post",
            "put",
            "delete",
            "Client",
        }:
            for kw in node.keywords:
                if (
                    kw.arg == "verify"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                ):
                    findings.append(
                        create_finding(
                            title="TLS Certificate Verification Disabled (verify=False)",
                            affected_asset=root.name,
                            location=loc,
                            discovery_tool=TOOL_NAME,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            evidence=f"{call_name}(..., verify=False) pada baris {lineno}",
                            description="Validasi sertifikat TLS dinonaktifkan secara eksplisit.",
                            impact="Koneksi keluar rentan terhadap intersepsi man-in-the-middle (MITM).",
                            remediation="Hapus `verify=False` atau gunakan CA bundle resmi (`verify='/path/to/ca.pem'`).",
                            cwe_ids=["CWE-295"],
                        )
                    )

        # Weak hash functions (md5 / sha1)
        if call_name in {"hashlib.md5", "hashlib.sha1"}:
            findings.append(
                create_finding(
                    title=f"Weak Hash Algorithm Used ({call_name})",
                    affected_asset=root.name,
                    location=loc,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.LOW,
                    confidence=Confidence.LOW,
                    evidence=f"Pemanggilan `{call_name}()` pada baris {lineno}",
                    description=f"Algoritma hash `{call_name}` tidak direkomendasikan untuk tujuan keamanan.",
                    impact="Aman hanya untuk checksum non-kriptografis; rentan kolisi bila dipakai untuk keamanan/password.",
                    remediation="Gunakan SHA-256/SHA-3 untuk integritas, atau Argon2id/scrypt/bcrypt untuk password.",
                    cwe_ids=["CWE-327"],
                )
            )
    return findings


def _scan_dockerfile(path: Path, source: str, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel = str(path.relative_to(root)) if root != path else path.name
    lines = source.splitlines()
    has_user = False
    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if line.upper().startswith("FROM ") and ":latest" in line.lower():
            findings.append(
                create_finding(
                    title="Dockerfile Uses Unpinned ':latest' Base Image",
                    affected_asset=root.name,
                    location=f"{rel}:{idx}",
                    discovery_tool=TOOL_NAME,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    evidence=line,
                    description="Image dasar Dockerfile menggunakan tag `:latest` yang berubah-ubah.",
                    impact="Build menjadi tidak reproducible dan berisiko menarik perubahan tidak terduga.",
                    remediation="Sematkan versi spesifik atau digest SHA-256 pada base image.",
                    cwe_ids=["CWE-1104"],
                )
            )
        if line.upper().startswith("USER "):
            has_user = True
            if line.split(None, 1)[1].strip().lower() in {"root", "0"}:
                findings.append(
                    create_finding(
                        title="Container Explicitly Configured to Run as Root",
                        affected_asset=root.name,
                        location=f"{rel}:{idx}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        evidence=line,
                        description="Instruksi Dockerfile menetapkan `USER root`.",
                        impact="Memperbesar dampak jika aplikasi di dalam container terkompromi.",
                        remediation="Buat dan gunakan akun non-root di dalam Dockerfile.",
                        cwe_ids=["CWE-250"],
                    )
                )
    if not has_user and any(ln.strip().upper().startswith("FROM ") for ln in lines):
        findings.append(
            create_finding(
                title="Dockerfile Missing Non-Root USER Instruction",
                affected_asset=root.name,
                location=rel,
                discovery_tool=TOOL_NAME,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                evidence="Tidak ditemukan instruksi `USER` pada Dockerfile.",
                description="Container berpotensi berjalan sebagai root secara default.",
                impact="Meningkatkan risiko privilege escalation di lingkungan container.",
                remediation="Tambahkan instruksi `USER <non-root-user>` sebelum `CMD`/`ENTRYPOINT`.",
            )
        )
    return findings


def _scan_requirements(path: Path, source: str, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel = str(path.relative_to(root)) if root != path else path.name
    unpinned: list[str] = []
    for raw_line in source.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        if "==" not in line:
            unpinned.append(line)
    if unpinned:
        findings.append(
            create_finding(
                title=f"Unpinned Python Dependencies in {path.name}",
                affected_asset=root.name,
                location=rel,
                discovery_tool=TOOL_NAME,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                evidence=f"Contoh paket tanpa pin '==': {', '.join(unpinned[:8])}",
                description=f"{len(unpinned)} dependensi tidak mengunci versi eksak.",
                impact="Mengurangi reproduktibilitas dan meningkatkan risiko supply chain (OWASP A03:2025).",
                remediation="Sematkan versi eksak (`==`) dan pertimbangkan verifikasi hash (`--require-hashes`).",
                cwe_ids=["CWE-1104", "CWE-1395"],
            )
        )
    return findings


def run_local_code_scan(
    target: ResolvedTarget,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> ToolExecutionResult:
    """Scan local source code safely while skipping sensitive files and redacting all matches."""
    start = time.monotonic()
    root = Path(target.normalized)
    if not root.exists():
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=False,
            duration_seconds=round(time.monotonic() - start, 3),
            error_message=f"Path lokal tidak ditemukan: {root}",
        )

    findings: list[Finding] = []
    warnings: list[str] = []
    scanned_files = 0
    skipped_sensitive = 0
    deadline_hit = False

    def _check_cancel_and_deadline() -> bool:
        nonlocal deadline_hit
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Pemindaian kode sumber dibatalkan.")
        if deadline is not None and time.monotonic() >= deadline:
            deadline_hit = True
            return True
        return False

    candidates: list[Path] = []
    if root.is_file():
        candidates = [root]
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            if _check_cancel_and_deadline():
                break
            dirnames[:] = sorted(d for d in dirnames if not is_ignored_scan_dir(d))
            for fname in sorted(filenames):
                if _check_cancel_and_deadline():
                    break
                if len(candidates) >= _MAX_FILES:
                    warnings.append(
                        f"Batas {_MAX_FILES} file tercapai; sebagian file tidak dipindai."
                    )
                    break
                candidates.append(Path(dirpath) / fname)
            if deadline_hit or len(candidates) >= _MAX_FILES:
                break

    if not deadline_hit:
        for path in candidates:
            if _check_cancel_and_deadline():
                break
            if is_sensitive_path(path):
                skipped_sensitive += 1
                continue
            is_dockerfile = path.name.lower() == "dockerfile" or path.name.lower().startswith(
                "dockerfile."
            )
            is_reqs = path.name.lower().startswith("requirements") and path.suffix.lower() == ".txt"
            if not is_dockerfile and not is_reqs and path.suffix.lower() not in _SCANNABLE_SUFFIXES:
                continue
            if path.is_symlink():
                continue
            try:
                if path.stat().st_size > _MAX_FILE_BYTES:
                    continue
                source = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            scanned_files += 1
            rel = str(path.relative_to(root)) if root != path else path.name

            # Secret pattern scan (NEVER store raw secret value!)
            if path.name != ".env.example":
                for lineno, line in enumerate(source.splitlines(), start=1):
                    if _check_cancel_and_deadline():
                        break
                    for title, pattern, sev in _SECRET_PATTERNS:
                        match = pattern.search(line)
                        if not match:
                            continue
                        # Ignore obvious dummy/placeholder assignments in docs or examples
                        matched_str = match.group(1) if match.groups() else match.group(0)
                        if _looks_like_placeholder(matched_str) or _looks_like_placeholder(line):
                            continue
                        findings.append(
                            create_finding(
                                title=title,
                                category="secrets",
                                context="hardcoded_secret",
                                detection_method="regex_pattern",
                                affected_asset=root.name,
                                location=f"{rel}:{lineno}",
                                discovery_tool=TOOL_NAME,
                                severity=sev,
                                confidence=Confidence.MEDIUM,
                                evidence=f"Pola kredensial terdeteksi pada baris {lineno} (nilai disamarkan demi keamanan).",
                                description="Potensi kredensial/token/kunci privat ter-hardcode di kode sumber.",
                                impact="Kebocoran kredensial dapat memberikan akses tidak sah ke layanan terkait.",
                                remediation="Pindahkan rahasia ke secret manager atau environment variable lokal yang tidak di-commit, lalu rotasi kunci tersebut.",
                                cwe_ids=["CWE-798"],
                            )
                        )
            if deadline_hit:
                break

            if path.suffix.lower() == ".py":
                findings.extend(_scan_python_ast(path, source, root))
            if _check_cancel_and_deadline():
                break
            lang = detect_language_tag(path)
            if lang != "text":
                for lineno, line in enumerate(source.splitlines(), start=1):
                    if _check_cancel_and_deadline():
                        break
                    stripped = line.strip()
                    if not stripped or stripped.startswith(("#", "//")):
                        continue
                    for title, cat, ctx, pat, sev, desc, rem, cwes, langs in _EXTRA_CODE_RULES:
                        if lang in langs and pat.search(line):
                            findings.append(
                                create_finding(
                                    title=title,
                                    category=cat,
                                    context=ctx,
                                    detection_method="regex_pattern",
                                    affected_asset=root.name,
                                    location=f"{rel}:{lineno}",
                                    discovery_tool=TOOL_NAME,
                                    severity=sev,
                                    confidence=Confidence.LOW,
                                    verification_status=VerificationStatus.POTENTIAL,
                                    evidence=f"Pola {ctx} terdeteksi pada baris {lineno}.",
                                    description=f"{desc} (Deteksi pola statis; bukan bukti eksploitasi).",
                                    impact="Berpotensi melemahkan keamanan file, host, atau konfigurasi aplikasi.",
                                    remediation=rem,
                                    cwe_ids=cwes,
                                )
                            )
            if deadline_hit:
                break
            if is_dockerfile:
                findings.extend(_scan_dockerfile(path, source, root))
            if is_reqs:
                findings.extend(_scan_requirements(path, source, root))

    if deadline_hit:
        warnings.append(
            "Batas waktu pemindaian kode tercapai; penelusuran berhenti lebih awal dan hasil belum lengkap."
        )
    if skipped_sensitive:
        warnings.append(
            f"{skipped_sensitive} file sensitif (.env/key/credentials) dilewati otomatis sesuai kebijakan privasi ANTXS."
        )

    return ToolExecutionResult(
        tool_name=TOOL_NAME,
        tool_version="builtin-1.0",
        success=True,
        duration_seconds=round(time.monotonic() - start, 3),
        findings=findings,
        warnings=warnings,
        metadata={
            "scanned_files": scanned_files,
            "skipped_sensitive_files": skipped_sensitive,
            "truncated_by_deadline": deadline_hit,
        },
    )
