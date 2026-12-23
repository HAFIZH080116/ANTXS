"""Built-in passive HTTP web security inspector (headers, cookies, CORS, methods, exposure)."""

from __future__ import annotations

import re
import threading
import time
from urllib.parse import urljoin

import httpx

from antxs.core.exceptions import ScanCancelledError, ScopeError
from antxs.core.models import (
    Confidence,
    Finding,
    ResolvedTarget,
    ScanProfile,
    Severity,
    ToolExecutionResult,
)
from antxs.engines.base_engine import MAX_HTTP_BODY_CHARS, HttpSnapshot
from antxs.findings.normalizer import create_finding
from antxs.security.http_client import create_scoped_http_transport
from antxs.security.redaction import redact_headers, redact_text
from antxs.security.scope import ScopeManager

TOOL_NAME = "antxs-web-passive"

_STACK_TRACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Python Traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("Java Exception", re.compile(r"at [a-zA-Z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\)")),
    ("PHP Fatal/Warning", re.compile(r"(?:Fatal error|Warning):\s+.+\s+in\s+.+\s+on line\s+\d+")),
    ("ASP.NET Stack Trace", re.compile(r"Server Error in '/' Application\.")),
    (
        "SQL Error Disclosure",
        re.compile(r"(?i)(?:SQL syntax.*MySQL|PostgreSQL.*ERROR|ORA-\d{5}|SQLite3::SQLException)"),
    ),
)

_TECHNOLOGY_HEADER_HINTS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
)


def _extract_url(target: ResolvedTarget) -> str:
    if target.normalized.startswith(("http://", "https://")):
        return target.normalized
    port_suffix = f":{target.port}" if target.port and target.port not in {80, 443} else ""
    scheme = "https" if target.port != 80 else "http"
    return f"{scheme}://{target.host}{port_suffix}/"


def _analyze_security_headers(headers: httpx.Headers, url: str, asset: str) -> list[Finding]:
    findings: list[Finding] = []
    lower = {k.lower(): v for k, v in headers.items()}

    checks: list[tuple[str, str, Severity, list[str], str, str, str]] = [
        (
            "content-security-policy",
            "Missing Content-Security-Policy (CSP) Header",
            Severity.MEDIUM,
            ["CWE-693", "CWE-79"],
            "Respons HTTP tidak menyertakan header Content-Security-Policy (CSP).",
            "Meningkatkan risiko eksekusi skrip tidak sah (XSS) dan injeksi resource berbahaya.",
            "Tambahkan header Content-Security-Policy ketat sesuai sumber daya resmi aplikasi (mis. default-src 'self').",
        ),
        (
            "x-content-type-options",
            "Missing X-Content-Type-Options Header",
            Severity.LOW,
            ["CWE-693"],
            "Header X-Content-Type-Options: nosniff tidak ditemukan pada respons HTTP.",
            "Browser berpotensi melakukan MIME-sniffing terhadap konten respons.",
            "Tetapkan header `X-Content-Type-Options: nosniff` pada web server atau reverse proxy.",
        ),
        (
            "referrer-policy",
            "Missing Referrer-Policy Header",
            Severity.LOW,
            ["CWE-200", "CWE-693"],
            "Header Referrer-Policy tidak diatur.",
            "URL beserta parameter berpotensi bocor ke situs eksternal melalui header Referer.",
            "Tambahkan `Referrer-Policy: strict-origin-when-cross-origin` atau lebih ketat.",
        ),
        (
            "permissions-policy",
            "Missing Permissions-Policy Header",
            Severity.INFORMATIONAL,
            ["CWE-693"],
            "Header Permissions-Policy tidak ditemukan.",
            "Fitur browser sensitif (kamera, mikrofon, geolokasi) tidak dibatasi secara eksplisit.",
            "Konfigurasikan `Permissions-Policy` untuk menonaktifkan API browser yang tidak diperlukan.",
        ),
        (
            "cross-origin-opener-policy",
            "Missing Cross-Origin-Opener-Policy Header",
            Severity.INFORMATIONAL,
            ["CWE-693"],
            "Header Cross-Origin-Opener-Policy (COOP) tidak ditemukan.",
            "Isolasi browsing context lintas origin menjadi lebih lemah.",
            "Pertimbangkan menambahkan `Cross-Origin-Opener-Policy: same-origin` jika kompatibel.",
        ),
    ]

    for hdr_name, title, severity, cwes, desc, impact, rem in checks:
        if hdr_name not in lower:
            findings.append(
                create_finding(
                    title=title,
                    affected_asset=asset,
                    location=url,
                    discovery_tool=TOOL_NAME,
                    severity=severity,
                    confidence=Confidence.HIGH,
                    evidence=f"Header '{hdr_name}' tidak ada pada respons {url}.",
                    description=desc,
                    impact=impact,
                    remediation=rem,
                    cwe_ids=cwes,
                    references=[
                        "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"
                    ],
                )
            )
        elif hdr_name == "x-content-type-options" and lower[hdr_name].strip().lower() != "nosniff":
            findings.append(
                create_finding(
                    title="Weak X-Content-Type-Options Header Value",
                    affected_asset=asset,
                    location=url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    evidence=f"X-Content-Type-Options: {lower[hdr_name]}",
                    description="Nilai header X-Content-Type-Options bukan 'nosniff'.",
                    impact="Perlindungan terhadap MIME-sniffing tidak efektif.",
                    remediation="Atur nilainya tepat menjadi `nosniff`.",
                    cwe_ids=["CWE-693"],
                )
            )
        elif hdr_name == "content-security-policy":
            csp = lower[hdr_name].lower()
            if "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
                findings.append(
                    create_finding(
                        title="Permissive Content-Security-Policy Directives",
                        affected_asset=asset,
                        location=url,
                        discovery_tool=TOOL_NAME,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        evidence=f"Content-Security-Policy: {redact_text(lower[hdr_name], max_length=300)}",
                        description="CSP mengandung directive 'unsafe-inline' atau 'unsafe-eval'.",
                        impact="Mengurangi efektivitas CSP dalam memitigasi serangan XSS.",
                        remediation="Ganti 'unsafe-inline' dengan nonce/hash dan hindari 'unsafe-eval'.",
                        cwe_ids=["CWE-693", "CWE-79"],
                    )
                )

    # HSTS (only relevant on HTTPS responses)
    if url.startswith("https://") and "strict-transport-security" not in lower:
        findings.append(
            create_finding(
                title="Missing Strict-Transport-Security (HSTS) Header",
                affected_asset=asset,
                location=url,
                discovery_tool=TOOL_NAME,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                evidence=f"Respons HTTPS dari {url} tidak menyertakan Strict-Transport-Security.",
                description="Header HSTS belum dikonfigurasi pada koneksi HTTPS.",
                impact="Pengguna berisiko mengalami downgrade attack ke HTTP pada akses awal.",
                remediation="Tambahkan `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                cwe_ids=["CWE-319", "CWE-693"],
            )
        )

    # Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
    has_frame_ancestors = "frame-ancestors" in lower.get("content-security-policy", "").lower()
    if "x-frame-options" not in lower and not has_frame_ancestors:
        findings.append(
            create_finding(
                title="Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                affected_asset=asset,
                location=url,
                discovery_tool=TOOL_NAME,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                evidence="Header X-Frame-Options maupun CSP frame-ancestors tidak ditemukan.",
                description="Halaman tidak membatasi penyematan dalam <iframe> dari domain lain.",
                impact="Berpotensi disalahgunakan untuk serangan clickjacking (UI redressing).",
                remediation="Tambahkan `X-Frame-Options: DENY` (atau `SAMEORIGIN`) dan/atau CSP `frame-ancestors 'none'`.",
                cwe_ids=["CWE-1021", "CWE-693"],
            )
        )

    # Technology / banner disclosure
    disclosed = [
        f"{h}: {lower[h]}" for h in _TECHNOLOGY_HEADER_HINTS if h in lower and lower[h].strip()
    ]
    if disclosed:
        findings.append(
            create_finding(
                title="Server Technology Header Disclosure",
                affected_asset=asset,
                location=url,
                discovery_tool=TOOL_NAME,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                evidence="\n".join(disclosed),
                description="Header respons mengungkapkan detail perangkat lunak server atau framework.",
                impact="Mempermudah pemetaan teknologi dan versi oleh pihak eksternal.",
                remediation="Sembunyikan atau minimalkan header banner (mis. server_tokens off di Nginx, expose_php = Off).",
                cwe_ids=["CWE-200"],
            )
        )

    return findings


def _analyze_cookies(headers: httpx.Headers, url: str, asset: str) -> list[Finding]:
    findings: list[Finding] = []
    raw_cookies = headers.get_list("set-cookie")
    is_https = url.startswith("https://")
    for raw_cookie in raw_cookies:
        parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs_lower = {p.lower().split("=", 1)[0].strip(): p for p in parts[1:]}
        redacted_cookie = redact_headers({"Set-Cookie": raw_cookie})["Set-Cookie"]

        missing_flags: list[str] = []
        cwes: list[str] = []
        if is_https and "secure" not in attrs_lower:
            missing_flags.append("Secure")
            cwes.append("CWE-614")
        if "httponly" not in attrs_lower:
            missing_flags.append("HttpOnly")
            cwes.append("CWE-1004")
        if "samesite" not in attrs_lower:
            missing_flags.append("SameSite")
            cwes.append("CWE-1275")
        else:
            ss_val = attrs_lower["samesite"].split("=", 1)[-1].strip().lower()
            if ss_val == "none" and "secure" not in attrs_lower:
                findings.append(
                    create_finding(
                        title=f"Cookie '{name}' Uses SameSite=None Without Secure",
                        affected_asset=asset,
                        location=url,
                        discovery_tool=TOOL_NAME,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        evidence=redacted_cookie,
                        description=f"Cookie '{name}' menyetel SameSite=None tanpa atribut Secure.",
                        impact="Cookie rentan ditransmisikan tidak aman atau ditolak browser modern.",
                        remediation="Tambahkan atribut `Secure` pada cookie dengan `SameSite=None`.",
                        cwe_ids=["CWE-614", "CWE-1275"],
                    )
                )

        if missing_flags:
            is_session_like = any(
                k in name.lower() for k in ("session", "sess", "sid", "auth", "token", "jwt")
            )
            severity = (
                Severity.MEDIUM
                if (is_session_like and "HttpOnly" in missing_flags)
                else Severity.LOW
            )
            findings.append(
                create_finding(
                    title=f"Cookie '{name}' Missing Security Attributes ({', '.join(missing_flags)})",
                    affected_asset=asset,
                    location=url,
                    discovery_tool=TOOL_NAME,
                    severity=severity,
                    confidence=Confidence.HIGH,
                    evidence=redacted_cookie,
                    description=(
                        f"Cookie '{name}' tidak memiliki atribut keamanan: {', '.join(missing_flags)}."
                    ),
                    impact="Meningkatkan risiko pencurian cookie melalui XSS, intersepsi jaringan, atau CSRF.",
                    remediation="Aktifkan atribut `Secure`, `HttpOnly`, dan `SameSite=Lax` (atau `Strict`).",
                    cwe_ids=sorted(set(cwes)),
                )
            )
    return findings


def _analyze_cors(headers: httpx.Headers, url: str, asset: str) -> list[Finding]:
    findings: list[Finding] = []
    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            create_finding(
                title="Overly Permissive CORS Policy With Credentials",
                affected_asset=asset,
                location=url,
                discovery_tool=TOOL_NAME,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                evidence=f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                description="Konfigurasi CORS menggabungkan wildcard '*' dengan Allow-Credentials: true.",
                impact="Berpotensi memungkinkan akses lintas origin tidak sah ke data sensitif.",
                remediation="Ganti wildcard dengan allowlist origin eksplisit yang tepercaya.",
                cwe_ids=["CWE-942"],
            )
        )
    elif acao == "*":
        findings.append(
            create_finding(
                title="Wildcard Access-Control-Allow-Origin Header",
                affected_asset=asset,
                location=url,
                discovery_tool=TOOL_NAME,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                evidence=f"Access-Control-Allow-Origin: {acao}",
                description="Respons mengizinkan pembacaan lintas origin dari domain mana pun ('*').",
                impact="Aman hanya untuk resource publik non-sensitif; berisiko jika dipakai pada endpoint terautentikasi.",
                remediation="Batasi CORS ke origin tepercaya bila endpoint mengembalikan data privat.",
                cwe_ids=["CWE-942"],
            )
        )
    return findings


def fetch_http_snapshot(
    target: ResolvedTarget,
    scope_manager: ScopeManager,
    *,
    timeout: float = 15.0,
    rate_limit_rps: float = 2.0,
    allow_internal: bool = False,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> tuple[HttpSnapshot | None, list[str], str | None]:
    """Perform one safe, scope-locked GET request and return a reusable HttpSnapshot."""
    start = time.monotonic()
    local_deadline = start + max(0.0, timeout)
    effective_deadline = min(local_deadline, deadline) if deadline is not None else local_deadline
    url = _extract_url(target)
    warnings: list[str] = []
    redirect_chain: list[str] = []
    delay = 1.0 / max(rate_limit_rps, 0.1)

    def _check_cancel() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Pemindaian web pasif dibatalkan.")

    def _remaining() -> float:
        return effective_deadline - time.monotonic()

    _check_cancel()
    initial_rem = _remaining()
    if initial_rem <= 0:
        warnings.append("Batas waktu HTTP tercapai sebelum permintaan dimulai.")
        return None, warnings, f"Batas waktu habis sebelum mengakses {url}."

    try:
        transport = create_scoped_http_transport(
            scope_manager,
            allow_internal=allow_internal,
            verify=True,
            dns_timeout=min(initial_rem, 5.0),
            cancel_event=cancel_event,
        )
        with httpx.Client(
            transport=transport,
            timeout=httpx.Timeout(min(initial_rem, 20.0)),
            follow_redirects=False,
            verify=True,
            trust_env=False,
            headers={"User-Agent": "ANTXS-Security-Assessment/1.1 (Defensive Local Scanner)"},
        ) as client:
            current_url = url
            resp: httpx.Response | None = None
            for hop in range(6):
                _check_cancel()
                hop_rem = _remaining()
                if hop_rem <= 0:
                    warnings.append("Batas waktu tercapai; redirect berikutnya dihentikan.")
                    break
                if hop > 0:
                    sleep_time = min(delay, 2.0, hop_rem)
                    if sleep_time > 0:
                        time.sleep(sleep_time)
                    _check_cancel()
                    hop_rem = _remaining()
                    if hop_rem <= 0:
                        warnings.append("Batas waktu tercapai; redirect berikutnya dihentikan.")
                        break
                resp = client.get(current_url, timeout=httpx.Timeout(min(hop_rem, 20.0)))
                if resp.is_redirect and "location" in resp.headers:
                    _check_cancel()
                    if _remaining() <= 0:
                        warnings.append("Batas waktu tercapai; redirect berikutnya dihentikan.")
                        break
                    next_url = urljoin(current_url, resp.headers["location"])
                    in_scope, reason = scope_manager.is_redirect_in_scope(
                        target,
                        next_url,
                        allow_internal=allow_internal,
                        resolve_dns=not target.is_internal,
                        deadline=effective_deadline,
                        cancel_event=cancel_event,
                    )
                    if not in_scope:
                        warnings.append(f"Redirect dihentikan: {reason}")
                        break
                    if _remaining() <= 0:
                        warnings.append("Batas waktu tercapai; redirect berikutnya dihentikan.")
                        break
                    redirect_chain.append(next_url)
                    current_url = next_url
                    continue
                break

            if resp is None:
                return None, warnings, "Tidak ada respons HTTP yang diterima."

            ctype = resp.headers.get("content-type", "")
            body_sample = (
                resp.text[:MAX_HTTP_BODY_CHARS]
                if ctype.startswith(("text/", "application/json", "application/xml"))
                else ""
            )
            snapshot = HttpSnapshot(
                url=url,
                final_url=current_url,
                status_code=resp.status_code,
                headers=redact_headers(dict(resp.headers)),
                set_cookie_headers=resp.headers.get_list("set-cookie"),
                body=body_sample,
                content_type=ctype,
                redirect_chain=redirect_chain,
            )
            return snapshot, warnings, None
    except ScopeError as exc:
        return None, warnings, f"Koneksi diblokir oleh kebijakan scope: {exc.message}"
    except httpx.ConnectError as exc:
        return None, warnings, f"Gagal terhubung ke {url}: {exc}"
    except httpx.TimeoutException:
        return None, warnings, f"Timeout saat mengakses {url}."
    except httpx.HTTPError as exc:
        return (
            None,
            warnings,
            f"Kesalahan HTTP saat memindai {url}: {redact_text(str(exc), max_length=256)}",
        )


def run_web_passive_scan(
    target: ResolvedTarget,
    scope_manager: ScopeManager,
    *,
    profile: ScanProfile = ScanProfile.QUICK,
    timeout: float = 15.0,
    rate_limit_rps: float = 2.0,
    allow_internal: bool = False,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
    http_snapshot: HttpSnapshot | None = None,
) -> ToolExecutionResult:
    """Perform a safe, read-only passive HTTP inspection adhering strictly to scope."""
    start = time.monotonic()
    local_deadline = start + max(0.0, timeout)
    effective_deadline = min(local_deadline, deadline) if deadline is not None else local_deadline
    url = _extract_url(target)
    asset = target.host or target.normalized
    findings: list[Finding] = []
    warnings: list[str] = []
    delay = 1.0 / max(rate_limit_rps, 0.1)

    def _check_cancel() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Pemindaian web pasif dibatalkan.")

    def _remaining() -> float:
        return effective_deadline - time.monotonic()

    if http_snapshot is None:
        http_snapshot, snap_warnings, snap_err = fetch_http_snapshot(
            target,
            scope_manager,
            timeout=timeout,
            rate_limit_rps=rate_limit_rps,
            allow_internal=allow_internal,
            cancel_event=cancel_event,
            deadline=effective_deadline,
        )
        warnings.extend(snap_warnings)
        if http_snapshot is None:
            return ToolExecutionResult(
                tool_name=TOOL_NAME,
                tool_version="builtin-1.1",
                success=False,
                duration_seconds=round(time.monotonic() - start, 3),
                error_message=snap_err or "Tidak ada respons HTTP yang diterima.",
                warnings=warnings,
            )

    status_code = http_snapshot.status_code
    headers_snapshot = http_snapshot.headers
    final_url = http_snapshot.final_url
    synthetic_headers = httpx.Headers(
        list(http_snapshot.headers.items())
        + [("set-cookie", c) for c in http_snapshot.set_cookie_headers]
    )

    # Flag plaintext HTTP usage
    if final_url.startswith("http://") and not target.is_internal:
        findings.append(
            create_finding(
                title="Unencrypted HTTP Service Without HTTPS Redirect",
                category="headers",
                context="transport_http",
                detection_method="passive_http",
                affected_asset=asset,
                location=final_url,
                discovery_tool=TOOL_NAME,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                evidence=f"Status {status_code} dilayani melalui HTTP tanpa redirect ke HTTPS.",
                description="Layanan melayani respons langsung melalui HTTP tanpa enkripsi TLS.",
                impact="Data dan kredensial rentan disadap atau dimodifikasi di jaringan (MITM).",
                remediation="Aktifkan TLS/HTTPS dan alihkan seluruh lalu lintas HTTP ke HTTPS (301).",
                cwe_ids=["CWE-319"],
            )
        )

    findings.extend(_analyze_security_headers(synthetic_headers, final_url, asset))
    findings.extend(_analyze_cookies(synthetic_headers, final_url, asset))
    findings.extend(_analyze_cors(synthetic_headers, final_url, asset))

    body_sample = http_snapshot.body[:100_000]
    for label, pattern in _STACK_TRACE_PATTERNS:
        if pattern.search(body_sample):
            findings.append(
                create_finding(
                    title=f"Verbose Error / {label} Disclosure",
                    category="exposure",
                    context="error_disclosure",
                    detection_method="passive_http",
                    affected_asset=asset,
                    location=final_url,
                    discovery_tool=TOOL_NAME,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    evidence=f"Pola '{label}' terdeteksi pada isi respons HTTP.",
                    description="Respons aplikasi memuat jejak error teknis atau stack trace.",
                    impact="Membocorkan detail internal (path file, struktur kode, atau versi database).",
                    remediation="Nonaktifkan mode debug di produksi dan tampilkan pesan error generik.",
                    cwe_ids=["CWE-209"],
                )
            )

    # Standard / Advanced / Deep: safe OPTIONS check & well-known metadata files (no brute-force)
    if profile in {ScanProfile.STANDARD, ScanProfile.ADVANCED, ScanProfile.DEEP}:
        _check_cancel()
        adv_rem = _remaining()
        if adv_rem <= 0:
            warnings.append(
                "Batas waktu tercapai; pemeriksaan lanjutan OPTIONS/security.txt dilewati."
            )
        else:
            try:
                transport = create_scoped_http_transport(
                    scope_manager,
                    allow_internal=allow_internal,
                    verify=True,
                    dns_timeout=min(adv_rem, 5.0),
                    cancel_event=cancel_event,
                )
                with httpx.Client(
                    transport=transport,
                    timeout=httpx.Timeout(min(adv_rem, 20.0)),
                    follow_redirects=False,
                    verify=True,
                    trust_env=False,
                    headers={
                        "User-Agent": "ANTXS-Security-Assessment/1.1 (Defensive Local Scanner)"
                    },
                ) as client:
                    _check_cancel()
                    opt_rem = _remaining()
                    if opt_rem > 0:
                        sleep_opt = min(delay, 2.0, opt_rem)
                        if sleep_opt > 0:
                            time.sleep(sleep_opt)
                        _check_cancel()
                        opt_rem = _remaining()
                    if opt_rem <= 0:
                        warnings.append(
                            "Batas waktu tercapai; pemeriksaan OPTIONS/security.txt dilewati."
                        )
                    else:
                        try:
                            opt_resp = client.options(
                                final_url, timeout=httpx.Timeout(min(opt_rem, 20.0))
                            )
                            allow_hdr = opt_resp.headers.get("allow", "")
                            risky_methods = [
                                m
                                for m in ("TRACE", "TRACK", "DEBUG", "PUT", "DELETE")
                                if m in allow_hdr.upper()
                            ]
                            if risky_methods:
                                findings.append(
                                    create_finding(
                                        title="Potentially Risky HTTP Methods Advertised",
                                        category="headers",
                                        context="http_methods",
                                        detection_method="passive_http",
                                        affected_asset=asset,
                                        location=final_url,
                                        discovery_tool=TOOL_NAME,
                                        severity=Severity.LOW,
                                        confidence=Confidence.MEDIUM,
                                        evidence=f"Allow: {allow_hdr}",
                                        description=f"Header Allow mencantumkan metode: {', '.join(risky_methods)}.",
                                        impact="Jika tidak dilindungi otorisasi, metode ini memperluas permukaan serangan.",
                                        remediation="Nonaktifkan metode HTTP yang tidak digunakan (khususnya TRACE/TRACK).",
                                        cwe_ids=["CWE-200"],
                                    )
                                )
                        except httpx.HTTPError:
                            pass

                        _check_cancel()
                        st_rem = _remaining()
                        if st_rem > 0:
                            sleep_st = min(delay, 2.0, st_rem)
                            if sleep_st > 0:
                                time.sleep(sleep_st)
                            _check_cancel()
                            st_rem = _remaining()
                        if st_rem <= 0:
                            warnings.append(
                                "Batas waktu tercapai; pemeriksaan security.txt dilewati."
                            )
                        else:
                            sec_txt_url = urljoin(final_url, "/.well-known/security.txt")
                            try:
                                st_resp = client.get(
                                    sec_txt_url, timeout=httpx.Timeout(min(st_rem, 20.0))
                                )
                                if st_resp.status_code != 200:
                                    findings.append(
                                        create_finding(
                                            title="Missing security.txt Vulnerability Disclosure File",
                                            category="exposure",
                                            context="security_txt",
                                            detection_method="passive_http",
                                            affected_asset=asset,
                                            location=sec_txt_url,
                                            discovery_tool=TOOL_NAME,
                                            severity=Severity.INFORMATIONAL,
                                            confidence=Confidence.HIGH,
                                            evidence=f"GET /.well-known/security.txt -> HTTP {st_resp.status_code}",
                                            description="File /.well-known/security.txt (RFC 9116) tidak ditemukan.",
                                            impact="Tidak ada dampak kerentanan langsung; mempersulit pelaporan kerentanan etis.",
                                            remediation="Tambahkan /.well-known/security.txt dengan kontak keamanan resmi.",
                                            cwe_ids=[],
                                            references=["https://www.rfc-editor.org/rfc/rfc9116"],
                                        )
                                    )
                            except httpx.HTTPError:
                                pass
            except (httpx.HTTPError, ScopeError) as exc:
                warnings.append(
                    f"Pemeriksaan lanjutan OPTIONS/security.txt dilewati: {redact_text(str(exc), max_length=120)}"
                )

    return ToolExecutionResult(
        tool_name=TOOL_NAME,
        tool_version="builtin-1.1",
        success=True,
        duration_seconds=round(time.monotonic() - start, 3),
        findings=findings,
        warnings=warnings,
        metadata={
            "url": url,
            "status_code": status_code,
            "headers": headers_snapshot,
        },
    )
