"""Safe Injection & Input Validation Engine (static SQL/ORM/CMD/SSTI/deser + passive DB errors)."""

from __future__ import annotations

import ast
import re
import threading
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
    HttpSnapshot,
    detect_language_tag,
    is_deadline_hit,
    iter_safe_source_files,
)
from antxs.findings.normalizer import create_finding
from antxs.security.redaction import redact_text

TOOL_NAME = "antxs-injection-engine"

_PASSIVE_ERROR_PATTERNS: tuple[tuple[str, str, re.Pattern[str], list[str]], ...] = (
    (
        "MySQL Syntax/Driver Error Disclosure",
        "sql_error_mysql",
        re.compile(
            r"(?i)(?:you have an error in your sql syntax|mysql_fetch_|mysqli_sql_exception)"
        ),
        ["CWE-89", "CWE-209"],
    ),
    (
        "PostgreSQL Error Disclosure",
        "sql_error_postgres",
        re.compile(r"(?i)(?:psycopg2\.errors\.|pg_query\(\):|ERROR:\s+syntax error at or near)"),
        ["CWE-89", "CWE-209"],
    ),
    (
        "SQLite Error Disclosure",
        "sql_error_sqlite",
        re.compile(r"(?i)(?:sqlite3\.OperationalError|SQLITE_ERROR|SQLite3::SQLException)"),
        ["CWE-89", "CWE-209"],
    ),
    (
        "Oracle/MSSQL Error Disclosure",
        "sql_error_enterprise",
        re.compile(
            r"(?i)(?:ORA-\d{5}|Unclosed quotation mark after the character string|ODBC SQL Server Driver)"
        ),
        ["CWE-89", "CWE-209"],
    ),
    (
        "Server-Side Template Error Disclosure",
        "ssti_error_template",
        re.compile(
            r"(?i)(?:jinja2\.exceptions\.TemplateSyntaxError|Twig\\Error\\SyntaxError|freemarker\.core\.ParseException)"
        ),
        ["CWE-1336", "CWE-209"],
    ),
)

_MULTILANG_RULES: tuple[
    tuple[str, str, re.Pattern[str], Severity, str, str, list[str], frozenset[str]], ...
] = (
    (
        "Potential SQL Query String Concatenation",
        "sql_concat",
        re.compile(
            r"""(?i)\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(?:\+\s*[$a-zA-Z_]|`\$\{|\.concat\(|sprintf\()"""
        ),
        Severity.HIGH,
        "Konstruksi query SQL tampak menggabungkan variabel string secara langsung.",
        "Gunakan parameterized query / prepared statement; jangan konkatenasi input pengguna ke SQL.",
        ["CWE-89"],
        frozenset({"javascript", "typescript", "php", "java", "go", "ruby"}),
    ),
    (
        "ORM Raw Query Method Used (Review Parameterization)",
        "orm_raw_query",
        re.compile(
            r"""(?i)(?:\$queryRawUnsafe\s*\(|\.extra\s*\(|\.raw\s*\(|sequelize\.literal\s*\(|RawSQL\s*\()"""
        ),
        Severity.MEDIUM,
        "Penggunaan metode raw query ORM dapat memicu SQL injection bila input tidak terikat parameter.",
        "Utamakan query builder terparameterisasi atau bind parameter eksplisit pada raw query.",
        ["CWE-89"],
        frozenset({"python", "javascript", "typescript", "ruby"}),
    ),
    (
        "Potential Command Execution Sink (OS Shell)",
        "command_sink",
        re.compile(
            r"""(?:\bchild_process\.exec\s*\(|\b(?:shell_exec|passthru)\s*\(|\bRuntime\.getRuntime\(\)\.exec\s*\(|\bexec\.Command\s*\(\s*["'](?:sh|bash|cmd)["'])"""
        ),
        Severity.HIGH,
        "Pemanggilan perintah OS tampak berpotensi mengeksekusi argumen melalui shell.",
        "Hindari pemanggilan shell, gunakan argument array tanpa shell, dan validasi input dengan allowlist.",
        ["CWE-78"],
        frozenset({"javascript", "typescript", "php", "java", "go"}),
    ),
    (
        "Unsafe PHP/Java Deserialization Pattern",
        "unsafe_deserialization",
        re.compile(
            r"""(?:\bunserialize\s*\(\s*\$|\bnew\s+ObjectInputStream\s*\(|\bMarshal\.load\s*\()"""
        ),
        Severity.HIGH,
        "Fungsi deserialisasi biner/objek pada data tidak tepercaya berisiko eksekusi kode arbitrer.",
        "Gunakan format data aman seperti JSON dengan validasi skema ketat.",
        ["CWE-502"],
        frozenset({"php", "java", "ruby"}),
    ),
    (
        "PHP Dynamic Command Function With Variable",
        "php_cmd_var",
        re.compile(r"""\b(?:system|exec|popen)\s*\([^)]*\$"""),
        Severity.HIGH,
        "Fungsi eksekusi perintah PHP menerima variabel secara dinamis.",
        "Hindari eksekusi OS berbasis input pengguna atau gunakan escapeshellarg() bersama allowlist ketat.",
        ["CWE-78"],
        frozenset({"php"}),
    ),
    (
        "Template Engine Dynamic String Compilation",
        "ssti_dynamic_template",
        re.compile(
            r"""(?i)(?:new\s+Twig\\Loader\\ArrayLoader|nunjucks\.renderString\s*\(|ejs\.render\s*\([^"'])"""
        ),
        Severity.MEDIUM,
        "Kompilasi template dari string dinamis dapat berisiko Server-Side Template Injection (SSTI).",
        "Gunakan file template statis dan kirim input pengguna hanya sebagai variabel data.",
        ["CWE-1336"],
        frozenset({"javascript", "typescript", "php"}),
    ),
)

_SQL_CALL_ATTRS = frozenset({"execute", "executemany", "executescript", "raw", "text"})


def _is_dynamic_sql_arg(node: ast.expr) -> bool:
    """Return True if an AST expression builds a SQL string dynamically (f-string, %, .format, +)."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    )


def _scan_python_injection_ast(rel: str, source: str, asset: str) -> list[Finding]:
    """AST-based Python detection for dynamic SQL, ORM raw, os.system/popen, SSTI, and deserialization."""
    findings: list[Finding] = []
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 0)
        loc = f"{rel}:{lineno}"

        call_name = ""
        attr_name = ""
        if isinstance(node.func, ast.Name):
            call_name = node.func.id
            attr_name = call_name
        elif isinstance(node.func, ast.Attribute):
            parent = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            attr_name = node.func.attr
            call_name = f"{parent}.{attr_name}" if parent else attr_name

        # SQL / ORM dynamic query construction
        if attr_name in _SQL_CALL_ATTRS and node.args and _is_dynamic_sql_arg(node.args[0]):
            findings.append(
                create_finding(
                    title=f"Potential SQL Injection via Dynamic Query ({call_name})",
                    category="injection",
                    context="sql_dynamic_query",
                    detection_method="ast_python",
                    affected_asset=asset,
                    location=loc,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence=f"{call_name}() menerima string dinamis (f-string/+/%/.format) pada baris {lineno}.",
                    description=(
                        "Query SQL tampak dibangun dengan konkatenasi/interpolasi string alih-alih parameter terikat. "
                        "Temuan statis ini bukan bukti eksploitasi otomatis."
                    ),
                    impact="Jika input berasal dari pengguna, penyerang dapat memanipulasi logika query database.",
                    remediation="Gunakan placeholder parameterized query (`?` atau `%s`) dengan tuple argumen terpisah.",
                    cwe_ids=["CWE-89"],
                )
            )

        # Command execution via os.system / os.popen
        if call_name in {"os.system", "os.popen"}:
            findings.append(
                create_finding(
                    title=f"OS Command Execution Sink ({call_name})",
                    category="injection",
                    context="command_injection_sink",
                    detection_method="ast_python",
                    affected_asset=asset,
                    location=loc,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence=f"Pemanggilan `{call_name}()` pada baris {lineno}.",
                    description=f"Fungsi `{call_name}()` mengeksekusi perintah melalui shell sistem operasi.",
                    impact="Berisiko command injection bila menerima argumen yang dipengaruhi pengguna.",
                    remediation="Ganti dengan `subprocess.run([...], shell=False)` dan validasi input dengan allowlist.",
                    cwe_ids=["CWE-78"],
                )
            )

        # Server-Side Template Injection indicators
        if (
            call_name
            in {
                "render_template_string",
                "flask.render_template_string",
                "Template",
                "jinja2.Template",
            }
            and node.args
            and not isinstance(node.args[0], ast.Constant)
        ):
            findings.append(
                create_finding(
                    title=f"Potential Server-Side Template Injection ({call_name})",
                    category="injection",
                    context="ssti_dynamic_template",
                    detection_method="ast_python",
                    affected_asset=asset,
                    location=loc,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence=f"{call_name}(<dynamic>) pada baris {lineno}.",
                    description="Template dikompilasi dari string dinamis sehingga berpotensi SSTI.",
                    impact="Input berbahaya pada template dapat memicu pengungkapan data atau eksekusi kode.",
                    remediation="Gunakan file template statis (`render_template`) dan kirim input sebagai konteks data.",
                    cwe_ids=["CWE-1336", "CWE-94"],
                )
            )

        # Unsafe deserialization (marshal / shelve)
        if call_name in {"marshal.load", "marshal.loads", "shelve.open"}:
            findings.append(
                create_finding(
                    title=f"Unsafe Deserialization Sink ({call_name})",
                    category="injection",
                    context="unsafe_deserialization",
                    detection_method="ast_python",
                    affected_asset=asset,
                    location=loc,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence=f"Pemanggilan `{call_name}()` pada baris {lineno}.",
                    description=f"Deserialisasi melalui `{call_name}` tidak aman untuk data tidak tepercaya.",
                    impact="Berpotensi menyebabkan eksekusi kode arbitrer atau kerusakan data.",
                    remediation="Gunakan JSON atau schema tervalidasi (Pydantic) untuk pertukaran data.",
                    cwe_ids=["CWE-502"],
                )
            )
    return findings


def _analyze_injection_source_impl(
    root: Path,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> tuple[list[Finding], int, bool]:
    """Scan local source files with deadline truncation tracking."""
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
            findings.extend(_scan_python_injection_ast(rel, source, root.name))
            if is_deadline_hit(cancel_event=cancel_event, deadline=deadline):
                truncated = True
                break

        for lineno, line in enumerate(source.splitlines(), start=1):
            if is_deadline_hit(cancel_event=cancel_event, deadline=deadline):
                truncated = True
                break
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue
            for title, ctx, pattern, sev, desc, rem, cwes, langs in _MULTILANG_RULES:
                if lang not in langs:
                    continue
                if pattern.search(line):
                    findings.append(
                        create_finding(
                            title=title,
                            category="injection",
                            context=ctx,
                            detection_method="regex_pattern",
                            affected_asset=root.name,
                            location=f"{rel}:{lineno}",
                            discovery_tool=TOOL_NAME,
                            severity=sev,
                            confidence=Confidence.LOW,
                            verification_status=VerificationStatus.POTENTIAL,
                            evidence=f"Pola {ctx} pada baris {lineno}: {redact_text(stripped, max_length=140)}",
                            description=f"{desc} (Pola statis; memerlukan tinjauan manual).",
                            impact="Berpotensi menyebabkan injeksi bila input tidak divalidasi/diparameterisasi.",
                            remediation=rem,
                            cwe_ids=cwes,
                        )
                    )
        if truncated:
            break
    if deadline_hit:
        truncated = True
    return findings, scanned, truncated


def analyze_injection_source(
    root: Path,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> tuple[list[Finding], int]:
    """Scan local source files for SQL/ORM/command/SSTI/deserialization indicators."""
    findings, scanned, _truncated = _analyze_injection_source_impl(
        root, cancel_event=cancel_event, deadline=deadline
    )
    return findings, scanned


def analyze_injection_http_passive(snapshot: HttpSnapshot, *, asset: str) -> list[Finding]:
    """Passively inspect HTTP responses for SQL/template error disclosures (zero payloads sent)."""
    findings: list[Finding] = []
    body = snapshot.body[:120_000]
    for title, ctx, pattern, cwes in _PASSIVE_ERROR_PATTERNS:
        if pattern.search(body):
            findings.append(
                create_finding(
                    title=title,
                    category="injection",
                    context=ctx,
                    detection_method="passive_http",
                    affected_asset=asset,
                    location=snapshot.final_url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence=f"Pola error '{ctx}' terdeteksi pada respons pasif (tanpa payload injeksi).",
                    description=(
                        "Respons server mengungkapkan pesan error database/template secara langsung. "
                        "Temuan ini bukan konfirmasi kerentanan SQLi/SSTI terverifikasi."
                    ),
                    impact="Membocorkan struktur internal dan dapat membantu penyerang memetakan backend.",
                    remediation="Tangani pengecualian di server, matikan debug di produksi, dan gunakan parameterized query.",
                    cwe_ids=cwes,
                )
            )
    return findings


class InjectionDetectionEngine(DetectionEngine):
    """Non-destructive injection indicator engine (static AST/regex + passive error analysis)."""

    name = TOOL_NAME
    category = "injection"

    def run(self, context: EngineContext) -> ToolExecutionResult:
        start = time.monotonic()
        if context.target.target_type == TargetType.LOCAL_PATH:
            findings, scanned, truncated = _analyze_injection_source_impl(
                Path(context.target.normalized),
                cancel_event=context.cancel_event,
                deadline=context.deadline,
            )
            metadata: dict[str, object] = {"scanned_files": scanned}
            warnings: list[str] = []
            if truncated:
                metadata["truncated_by_deadline"] = True
                warnings.append(
                    "Batas waktu pemindaian tercapai; analisis injeksi kode sumber dihentikan lebih awal (hasil belum lengkap)."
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

        if context.http_snapshot is None:
            return ToolExecutionResult(
                tool_name=self.name,
                tool_version=self.version,
                success=True,
                skipped=True,
                warnings=["Tidak ada respons HTTP untuk pemeriksaan error injeksi pasif."],
            )

        asset = context.target.host or context.target.normalized
        findings = analyze_injection_http_passive(context.http_snapshot, asset=asset)
        return ToolExecutionResult(
            tool_name=self.name,
            tool_version=self.version,
            success=True,
            duration_seconds=round(time.monotonic() - start, 3),
            findings=findings,
            metadata={"mode": "passive_only"},
        )
