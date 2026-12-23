"""Advanced XSS Detection Engine (static DOM/framework sinks, passive HTML context, safe marker reflection)."""

from __future__ import annotations

import ast
import re
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from antxs.core.exceptions import ScopeError
from antxs.core.models import (
    Confidence,
    Finding,
    ScanProfile,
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
from antxs.security.http_client import create_scoped_http_transport
from antxs.security.redaction import redact_text

TOOL_NAME = "antxs-xss-engine"

_XSS_STATIC_RULES: tuple[
    tuple[str, str, re.Pattern[str], Severity, str, str, list[str], frozenset[str]], ...
] = (
    (
        "DOM XSS Sink: Direct HTML Assignment (innerHTML/outerHTML)",
        "dom_html_sink",
        re.compile(r"\.(?:innerHTML|outerHTML)\s*(?:\+?=)"),
        Severity.MEDIUM,
        "Penugasan langsung ke `innerHTML` atau `outerHTML` berisiko DOM-based XSS bila menerima input pengguna.",
        "Gunakan `textContent`, `innerText`, atau sanitasi ketat dengan allowlist sebelum merender HTML.",
        ["CWE-79"],
        frozenset({"javascript", "typescript", "html"}),
    ),
    (
        "DOM XSS Sink: insertAdjacentHTML / document.write",
        "dom_write_sink",
        re.compile(r"\b(?:insertAdjacentHTML|document\.writeln?)\s*\("),
        Severity.MEDIUM,
        "Pemanggilan `insertAdjacentHTML()` atau `document.write()` menyisipkan markup mentah ke DOM.",
        "Bangun node DOM menggunakan `document.createElement()` dan `textContent`.",
        ["CWE-79"],
        frozenset({"javascript", "typescript", "html"}),
    ),
    (
        "Unsafe Client-Side Code Evaluation (eval/new Function)",
        "dom_eval_sink",
        re.compile(r"(?:\beval\s*\(|\bnew\s+Function\s*\(|setTimeout\s*\(\s*[\"'])"),
        Severity.HIGH,
        "Evaluasi kode JavaScript dinamis berisiko DOM XSS / eksekusi kode jika input tidak disaring.",
        "Hindari `eval()` dan `new Function()`; gunakan JSON.parse() atau pemetaan fungsi eksplisit.",
        ["CWE-79", "CWE-95"],
        frozenset({"javascript", "typescript", "html"}),
    ),
    (
        "React Unsafe HTML Rendering (dangerouslySetInnerHTML)",
        "react_unsafe_html",
        re.compile(r"\bdangerouslySetInnerHTML\b"),
        Severity.MEDIUM,
        "Penggunaan `dangerouslySetInnerHTML` melewati perlindungan auto-escaping bawaan React.",
        "Render teks biasa via JSX atau sanitasi HTML dengan pustaka tepercaya yang terverifikasi.",
        ["CWE-79"],
        frozenset({"javascript", "typescript"}),
    ),
    (
        "Vue Unsafe HTML Directive (v-html)",
        "vue_unsafe_html",
        re.compile(r"\bv-html\s*="),
        Severity.MEDIUM,
        "Direktif `v-html` di Vue merender string HTML mentah tanpa escaping.",
        "Gunakan interpolasi `{{ ... }}` atau sanitasi eksplisit untuk konten terpercaya saja.",
        ["CWE-79"],
        frozenset({"javascript", "typescript", "html"}),
    ),
    (
        "Angular Security Bypass (bypassSecurityTrust*)",
        "angular_trust_bypass",
        re.compile(r"\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\("),
        Severity.MEDIUM,
        "Bypass sanitasi bawaan Angular berisiko XSS bila menerima data dari luar.",
        "Hindari bypass sanitasi kecuali input berasal dari konstanta tepercaya yang tervalidasi.",
        ["CWE-79"],
        frozenset({"javascript", "typescript"}),
    ),
    (
        "Template Auto-Escape Bypass (Jinja2 |safe / Markup)",
        "template_safe_filter",
        re.compile(r"(?:\|\s*safe\b|autoescape\s*=\s*False|\{\{\{)"),
        Severity.MEDIUM,
        "Penonaktifan auto-escaping template dapat memicu reflected atau stored XSS.",
        "Aktifkan auto-escaping default dan hindari filter `|safe` untuk data pengguna.",
        ["CWE-79"],
        frozenset({"html", "python", "javascript", "typescript"}),
    ),
    (
        "PHP Unencoded Request Output (echo/print superglobal)",
        "php_raw_echo",
        re.compile(r"""(?i)\b(?:echo|print)\b[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)\s*\["""),
        Severity.HIGH,
        "Output langsung superglobal PHP tanpa `htmlspecialchars()` berisiko XSS.",
        "Lakukan output encoding sesuai konteks dengan `htmlspecialchars($val, ENT_QUOTES, 'UTF-8')`.",
        ["CWE-79"],
        frozenset({"php"}),
    ),
    (
        "Ruby Unsafe HTML Rendering (html_safe / raw)",
        "ruby_unsafe_html",
        re.compile(r"(?:\.html_safe\b|\braw\s*\([^)]*(?:params|@))"),
        Severity.MEDIUM,
        "Penggunaan `.html_safe` atau `raw()` melewati proteksi escaping bawaan Rails/ERB.",
        "Biarkan ERB meng-escape secara default atau sanitasi dengan allowlist ketat.",
        ["CWE-79"],
        frozenset({"ruby"}),
    ),
    (
        "Stored/Persistent Input Indicator Written Before Raw Rendering",
        "stored_xss_indicator",
        re.compile(r"""(?i)(?:localStorage|sessionStorage)\.setItem\([^)]*\)"""),
        Severity.LOW,
        "Penyimpanan sisi klien terdeteksi; pastikan nilainya di-encode saat dirender ulang.",
        "Perlakukan data dari storage browser sebagai input tidak tepercaya dan encode sebelum render.",
        ["CWE-79"],
        frozenset({"javascript", "typescript"}),
    ),
)

_INLINE_EVENT_RE = re.compile(
    r"""(?i)<[a-z][a-z0-9]*\b[^>]*\s(on(?:error|load|click|mouseover|focus|input|submit))\s*=""",
)
_SCRIPT_TAG_RE = re.compile(r"(?is)<script\b([^>]*)>(.*?)</script>")
_SENSITIVE_SOURCE_HINT_RE = re.compile(
    r"""(?i)(?:request\.(?:args|form|values|get_json|data)|req\.(?:query|body|params)|\$_(?:GET|POST|REQUEST)|location\.(?:search|hash))"""
)


def _scan_python_xss_ast(rel: str, source: str, asset: str) -> list[Finding]:
    """AST-based Python checks for Markup/render_template_string/autoescape=False."""
    findings: list[Finding] = []
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError:
        return findings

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

        if call_name in {"Markup", "markupsafe.Markup"} and node.args:
            arg0 = node.args[0]
            if not isinstance(arg0, ast.Constant):
                findings.append(
                    create_finding(
                        title="Unsafe Dynamic Markup() Construction (Bypass Auto-Escape)",
                        category="xss",
                        context="python_html_markup",
                        detection_method="ast_python",
                        affected_asset=asset,
                        location=f"{rel}:{lineno}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        verification_status=VerificationStatus.POTENTIAL,
                        evidence=f"{call_name}(<dynamic>) pada baris {lineno}",
                        description=(
                            "Objek `Markup()` menandai string dinamis sebagai HTML aman "
                            "sehingga tidak di-escape oleh template engine."
                        ),
                        impact="Jika berasal dari input pengguna, dapat memicu reflected/stored XSS.",
                        remediation="Gunakan `markupsafe.escape()` atau `Markup.escape()` untuk data dinamis.",
                        cwe_ids=["CWE-79"],
                    )
                )

        if call_name in {"Environment", "jinja2.Environment"}:
            has_autoescape = any(kw.arg == "autoescape" for kw in node.keywords)
            autoescape_false = any(
                kw.arg == "autoescape"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is False
                for kw in node.keywords
            )
            if not has_autoescape or autoescape_false:
                findings.append(
                    create_finding(
                        title="Jinja2 Environment Created Without Safe Auto-Escaping",
                        category="xss",
                        context="template_config",
                        detection_method="ast_python",
                        affected_asset=asset,
                        location=f"{rel}:{lineno}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        verification_status=VerificationStatus.POTENTIAL,
                        evidence=f"{call_name}() tanpa autoescape=True pada baris {lineno}",
                        description="Template environment Jinja2 tidak mengaktifkan autoescape HTML.",
                        impact="Data pengguna yang dirender di template berpotensi tidak ter-encode.",
                        remediation="Tetapkan `autoescape=select_autoescape(['html', 'xml'])`.",
                        cwe_ids=["CWE-79"],
                    )
                )
    return findings


def _analyze_xss_source_impl(
    root: Path,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> tuple[list[Finding], int, bool]:
    """Inspect local source code for XSS sinks with deadline truncation tracking."""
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
            findings.extend(_scan_python_xss_ast(rel, source, root.name))
            if is_deadline_hit(cancel_event=cancel_event, deadline=deadline):
                truncated = True
                break

        lines = source.splitlines()
        for lineno, line in enumerate(lines, start=1):
            if is_deadline_hit(cancel_event=cancel_event, deadline=deadline):
                truncated = True
                break
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue
            for title, ctx, pattern, sev, desc, rem, cwes, langs in _XSS_STATIC_RULES:
                if lang not in langs:
                    continue
                if pattern.search(line):
                    has_input_hint = bool(_SENSITIVE_SOURCE_HINT_RE.search(line))
                    findings.append(
                        create_finding(
                            title=title,
                            category="xss",
                            context=ctx,
                            detection_method="regex_pattern",
                            affected_asset=root.name,
                            location=f"{rel}:{lineno}",
                            discovery_tool=TOOL_NAME,
                            severity=sev,
                            confidence=Confidence.MEDIUM if has_input_hint else Confidence.LOW,
                            verification_status=VerificationStatus.POTENTIAL,
                            evidence=f"Pola {ctx} pada baris {lineno}: {redact_text(stripped, max_length=140)}",
                            description=(
                                f"{desc} (Deteksi pola statis; bukan bukti XSS tereksekusi otomatis)."
                            ),
                            impact="Berpotensi memungkinkan injeksi skrip sisi klien bila input tidak di-encode.",
                            remediation=rem,
                            cwe_ids=cwes,
                        )
                    )
        if truncated:
            break
    if deadline_hit:
        truncated = True
    return findings, scanned, truncated


def analyze_xss_source(
    root: Path,
    *,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> tuple[list[Finding], int]:
    """Inspect local source code for XSS sinks and unsafe HTML rendering patterns."""
    findings, scanned, _truncated = _analyze_xss_source_impl(
        root, cancel_event=cancel_event, deadline=deadline
    )
    return findings, scanned


def analyze_xss_html_passive(snapshot: HttpSnapshot, *, asset: str) -> list[Finding]:
    """Passively inspect HTTP HTML response context without sending attack payloads."""
    findings: list[Finding] = []
    ctype = snapshot.content_type.lower()
    if "html" not in ctype and "<html" not in snapshot.body[:500].lower():
        return findings

    lower_headers = {k.lower(): v for k, v in snapshot.headers.items()}
    csp = lower_headers.get("content-security-policy", "").lower()
    body = snapshot.body[:120_000]

    inline_events = _INLINE_EVENT_RE.findall(body)
    if inline_events:
        sample = ", ".join(sorted({e.lower() for e in inline_events})[:5])
        findings.append(
            create_finding(
                title="Inline HTML Event Handlers Detected in Response",
                category="xss",
                context="html_inline_event",
                detection_method="passive_http",
                affected_asset=asset,
                location=snapshot.final_url,
                discovery_tool=TOOL_NAME,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                verification_status=VerificationStatus.INFORMATIONAL,
                evidence=f"Atribut event inline ditemukan ({len(inline_events)}x): {sample}",
                description=(
                    "Halaman memuat atribut event handler inline (`onclick`, `onload`, dll.) "
                    "yang mempersulit penerapan CSP ketat tanpa `'unsafe-inline'`."
                ),
                impact="Memperlemah pertahanan defense-in-depth terhadap XSS.",
                remediation="Pindahkan event handler ke file JavaScript eksternal dan terapkan CSP dengan nonce.",
                cwe_ids=["CWE-79", "CWE-693"],
            )
        )

    inline_scripts_no_nonce = 0
    for attrs, content in _SCRIPT_TAG_RE.findall(body):
        if "src=" in attrs.lower() or not content.strip():
            continue
        if "nonce=" not in attrs.lower():
            inline_scripts_no_nonce += 1
        if "innerhtml" in content.lower() or "document.write(" in content.lower():
            findings.append(
                create_finding(
                    title="Inline Script Uses Potentially Unsafe DOM Sink",
                    category="xss",
                    context="html_inline_script",
                    detection_method="passive_http",
                    affected_asset=asset,
                    location=snapshot.final_url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.MEDIUM if not csp else Severity.LOW,
                    confidence=Confidence.LOW,
                    verification_status=VerificationStatus.POTENTIAL,
                    evidence="Skrip inline mengandung referensi `innerHTML` atau `document.write(`.",
                    description=(
                        "Respons HTML memuat skrip inline yang merujuk sink manipulasi DOM berisiko."
                    ),
                    impact="Jika skrip menerima data tidak tersanitasi, berpotensi memicu DOM XSS.",
                    remediation="Gunakan `textContent` dan terapkan CSP ketat berbasis nonce/hash.",
                    cwe_ids=["CWE-79"],
                )
            )
            break

    if inline_scripts_no_nonce > 0 and not csp:
        findings.append(
            create_finding(
                title="Inline Scripts Served Without Content-Security-Policy",
                category="xss",
                context="html_inline_script",
                detection_method="passive_http",
                affected_asset=asset,
                location=snapshot.final_url,
                discovery_tool=TOOL_NAME,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                verification_status=VerificationStatus.INFORMATIONAL,
                evidence=f"{inline_scripts_no_nonce} blok <script> inline tanpa nonce dan tanpa header CSP.",
                description="Skrip inline dikirim tanpa lapisan perlindungan Content-Security-Policy.",
                impact="Menghilangkan kontrol mitigasi sekunder bila terjadi injeksi markup.",
                remediation="Terapkan header CSP dengan nonce kriptografis per respons.",
                cwe_ids=["CWE-693", "CWE-79"],
            )
        )

    return findings


def _classify_reflection_context(body: str, marker: str) -> str:
    """Classify how a harmless alphanumeric marker appears in HTML (never executes JS)."""
    idx = body.find(marker)
    if idx == -1:
        return "not_reflected"
    before = body[max(0, idx - 80) : idx].lower()
    after = body[idx + len(marker) : idx + len(marker) + 40]
    if "<script" in before and "</script>" not in before:
        return "script_context"
    if re.search(r"""[a-z_-]+\s*=\s*["'][^"']*$""", before):
        return "html_attribute"
    if "<" in before and ">" not in before:
        return "html_tag_context"
    if "&lt;" in after[:10] or "&#" in before[-10:]:
        return "encoded_context"
    return "html_text_context"


def _check_safe_marker_reflection_impl(context: EngineContext) -> tuple[list[Finding], int, bool]:
    """Optional authorized non-destructive reflection check with deadline truncation flag."""
    findings: list[Finding] = []
    tested = 0
    truncated = False
    if (
        not context.authorize_active
        or context.offline
        or context.profile not in {ScanProfile.ADVANCED, ScanProfile.DEEP}
        or context.http_snapshot is None
    ):
        return findings, tested, truncated

    parsed = urlparse(context.http_snapshot.final_url)
    params = parse_qsl(parsed.query, keep_blank_values=True)
    if not params:
        return findings, tested, truncated

    asset = context.target.host or context.target.normalized
    marker = f"antxsref{uuid.uuid4().hex[:10]}"
    delay = min(1.0 / max(context.rate_limit_rps, 0.1), 2.0)
    sent_any = False
    req_timeout_cap = max(0.0, context.timeout)

    def _op_timeout(ceiling: float) -> float | None:
        rem = context.remaining_seconds()
        if rem is not None:
            if rem <= 0:
                return None
            return min(rem, req_timeout_cap, ceiling)
        if req_timeout_cap <= 0:
            return None
        return min(req_timeout_cap, ceiling)

    context.check_cancelled()
    init_dns_timeout = _op_timeout(5.0)
    init_http_timeout = _op_timeout(10.0)
    if init_dns_timeout is None or init_http_timeout is None:
        return findings, tested, context.is_deadline_exceeded()

    try:
        transport = create_scoped_http_transport(
            context.scope_manager,
            allow_internal=context.allow_internal,
            verify=True,
            dns_timeout=init_dns_timeout,
            cancel_event=context.cancel_event,
        )
        with httpx.Client(
            transport=transport,
            timeout=httpx.Timeout(init_http_timeout),
            follow_redirects=False,
            verify=True,
            trust_env=False,
            headers={"User-Agent": "ANTXS-Security-Assessment/1.1 (Safe Marker Check)"},
        ) as client:
            for idx, (param_name, _old_val) in enumerate(params[:5]):
                context.check_cancelled()
                if context.is_deadline_exceeded():
                    truncated = True
                    break
                test_params = list(params)
                test_params[idx] = (param_name, marker)
                test_url = urlunparse(parsed._replace(query=urlencode(test_params)))
                in_scope, _reason = context.scope_manager.is_redirect_in_scope(
                    context.target,
                    test_url,
                    allow_internal=context.allow_internal,
                    resolve_dns=not context.target.is_internal,
                    deadline=context.deadline,
                    cancel_event=context.cancel_event,
                )
                if not in_scope:
                    if context.is_deadline_exceeded():
                        truncated = True
                        break
                    continue
                if context.is_deadline_exceeded():
                    truncated = True
                    break
                if sent_any:
                    rem = context.remaining_seconds()
                    sleep_time = min(delay, rem) if rem is not None else delay
                    if sleep_time > 0:
                        time.sleep(sleep_time)
                    context.check_cancelled()
                    if context.is_deadline_exceeded():
                        truncated = True
                        break
                req_timeout = _op_timeout(10.0)
                if req_timeout is None:
                    truncated = context.is_deadline_exceeded()
                    break
                sent_any = True
                tested += 1
                resp = client.get(test_url, timeout=httpx.Timeout(req_timeout))
                if "html" not in resp.headers.get("content-type", "").lower():
                    continue
                ref_ctx = _classify_reflection_context(resp.text[:150_000], marker)
                if ref_ctx != "not_reflected":
                    sev = (
                        Severity.MEDIUM
                        if ref_ctx in {"script_context", "html_attribute", "html_tag_context"}
                        else Severity.LOW
                    )
                    findings.append(
                        create_finding(
                            title=f"Harmless Marker Reflected in Query Parameter '{param_name}'",
                            category="xss",
                            context=ref_ctx,
                            detection_method="safe_marker_reflection",
                            affected_asset=asset,
                            location=f"{parsed.path or '/'}?{param_name}=",
                            discovery_tool=TOOL_NAME,
                            severity=sev,
                            confidence=Confidence.MEDIUM,
                            verification_status=VerificationStatus.POTENTIAL,
                            evidence=(
                                f"Marker alfanumerik aman terpantul pada konteks '{ref_ctx}' "
                                "(payload berbahaya tidak dikirim)."
                            ),
                            description=(
                                f"Parameter query '{param_name}' memantulkan input alfanumerik ke respons HTML "
                                f"(konteks: {ref_ctx}). Pantulan teks biasa BUKAN bukti XSS tereksekusi."
                            ),
                            impact=(
                                "Jika aplikasi tidak menerapkan output encoding sesuai konteks pada karakter "
                                "khusus HTML/JS, parameter ini dapat berisiko reflected XSS."
                            ),
                            remediation=(
                                "Terapkan output encoding kontekstual (HTML entity, attribute, atau JS encoding) "
                                "serta header Content-Security-Policy ketat."
                            ),
                            cwe_ids=["CWE-79"],
                        )
                    )
    except (httpx.HTTPError, ScopeError):
        if context.is_deadline_exceeded():
            truncated = True
        return findings, tested, truncated

    return findings, tested, truncated


def check_safe_marker_reflection(context: EngineContext) -> tuple[list[Finding], int]:
    """Optional authorized non-destructive reflection check using harmless alphanumeric marker."""
    findings, tested, _truncated = _check_safe_marker_reflection_impl(context)
    return findings, tested


class XssDetectionEngine(DetectionEngine):
    """Unified XSS indicator engine (static sinks, passive HTML, optional safe marker check)."""

    name = TOOL_NAME
    category = "xss"

    def run(self, context: EngineContext) -> ToolExecutionResult:
        start = time.monotonic()
        findings: list[Finding] = []
        metadata: dict[str, object] = {}
        warnings: list[str] = []

        if context.target.target_type == TargetType.LOCAL_PATH:
            src_findings, scanned, truncated = _analyze_xss_source_impl(
                Path(context.target.normalized),
                cancel_event=context.cancel_event,
                deadline=context.deadline,
            )
            findings.extend(src_findings)
            metadata["scanned_files"] = scanned
            if truncated:
                metadata["truncated_by_deadline"] = True
                warnings.append(
                    "Batas waktu pemindaian tercapai; analisis XSS kode sumber dihentikan lebih awal (hasil belum lengkap)."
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
                warnings=["Tidak ada respons HTTP untuk analisis XSS pasif."],
            )

        if context.is_deadline_exceeded():
            return ToolExecutionResult(
                tool_name=self.name,
                tool_version=self.version,
                success=True,
                duration_seconds=round(time.monotonic() - start, 3),
                findings=findings,
                warnings=[
                    "Batas waktu pemindaian tercapai sebelum analisis XSS dimulai (hasil belum lengkap)."
                ],
                metadata={"truncated_by_deadline": True, "safe_marker_params_tested": 0},
            )

        asset = context.target.host or context.target.normalized
        findings.extend(analyze_xss_html_passive(context.http_snapshot, asset=asset))
        ref_findings, marker_tested, truncated = _check_safe_marker_reflection_impl(context)
        findings.extend(ref_findings)
        metadata["safe_marker_params_tested"] = marker_tested
        if truncated:
            metadata["truncated_by_deadline"] = True
            warnings.append(
                "Batas waktu pemindaian tercapai; pemeriksaan refleksi marker aman dihentikan lebih awal (hasil belum lengkap)."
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
