"""Built-in TLS protocol and X.509 certificate inspector using stdlib ssl + cryptography."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
import time
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from antxs.core.exceptions import ScanCancelledError, ScopeError
from antxs.core.models import (
    Confidence,
    Finding,
    ResolvedTarget,
    Severity,
    ToolExecutionResult,
)
from antxs.findings.normalizer import create_finding
from antxs.security.http_client import resolve_host_bounded
from antxs.security.scope import ScopeManager

TOOL_NAME = "antxs-tls"


def _remaining_timeout(deadline: float) -> float:
    return deadline - time.monotonic()


def _resolve_pinned_tls_ip(
    host: str,
    port: int,
    *,
    scope_manager: ScopeManager | None,
    allow_internal: bool,
    timeout: float,
    cancel_event: threading.Event | None,
) -> str:
    """Validate host/IP policy and pin a single DNS resolution before TLS dialing."""
    clean_host = host.strip().strip("[]").lower().rstrip(".")
    if not clean_host:
        raise ScopeError("Hostname TLS kosong.")

    checker = scope_manager if scope_manager is not None else ScopeManager()
    try:
        literal_ip = ipaddress.ip_address(clean_host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        checker._check_ip_policy(literal_ip, allow_internal=allow_internal)
        return str(literal_ip)

    if scope_manager is None:
        raise ScopeError("Resolusi hostname TLS memerlukan scope_manager eksplisit (fail-closed).")

    if clean_host == "localhost":
        if not allow_internal:
            raise ScopeError("Koneksi TLS menuju localhost diblokir secara default.")
        return "127.0.0.1"

    if timeout <= 0:
        raise ScopeError(f"Batas waktu resolusi DNS TLS habis untuk {clean_host}.")

    infos = resolve_host_bounded(
        clean_host,
        port,
        timeout=min(timeout, 5.0),
        cancel_event=cancel_event,
    )
    validated_ips: list[str] = []
    for info in infos:
        try:
            addr_str = str(info[4][0])
            resolved_ip = ipaddress.ip_address(addr_str)
        except (IndexError, TypeError, ValueError) as exc:
            raise ScopeError(
                f"Hasil resolusi DNS TLS tidak valid untuk {clean_host} (fail-closed)."
            ) from exc
        checker._check_ip_policy(resolved_ip, allow_internal=allow_internal)
        if addr_str not in validated_ips:
            validated_ips.append(addr_str)
    if not validated_ips:
        raise ScopeError(f"Tidak ada alamat IP TLS valid untuk {clean_host}.")
    return validated_ips[0]


def run_tls_inspection(
    target: ResolvedTarget,
    *,
    timeout: float = 10.0,
    scope_manager: ScopeManager | None = None,
    allow_internal: bool | None = None,
    cancel_event: threading.Event | None = None,
    deadline: float | None = None,
) -> ToolExecutionResult:
    """Inspect TLS protocol version, cipher, and X.509 certificate hygiene."""
    start = time.monotonic()
    local_deadline = start + max(0.0, timeout)
    effective_deadline = min(local_deadline, deadline) if deadline is not None else local_deadline

    host = target.host
    if not host:
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=True,
            skipped=True,
            warnings=["Target tidak memiliki hostname untuk inspeksi TLS."],
        )
    port = target.port or 443
    if target.scheme == "http" and port == 80:
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=True,
            skipped=True,
            warnings=["Target menggunakan HTTP polos (port 80); inspeksi TLS dilewati."],
        )

    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Inspeksi TLS dibatalkan sebelum resolusi DNS.")

    rem = _remaining_timeout(effective_deadline)
    if rem <= 0:
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=False,
            duration_seconds=round(time.monotonic() - start, 3),
            warnings=["Batas waktu inspeksi TLS tercapai sebelum koneksi dimulai."],
            error_message="Batas waktu inspeksi TLS habis sebelum koneksi dimulai.",
        )

    effective_internal = target.is_internal if allow_internal is None else allow_internal
    try:
        pinned_ip = _resolve_pinned_tls_ip(
            host,
            port,
            scope_manager=scope_manager,
            allow_internal=effective_internal,
            timeout=rem,
            cancel_event=cancel_event,
        )
    except ScopeError as exc:
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=False,
            duration_seconds=round(time.monotonic() - start, 3),
            error_message=f"Koneksi TLS diblokir oleh kebijakan scope: {exc.message}",
        )

    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Inspeksi TLS dibatalkan sebelum koneksi.")

    findings: list[Finding] = []
    warnings: list[str] = []
    cert_der: bytes | None = None
    tls_version: str | None = None
    cipher_name: str | None = None
    verified = True

    rem = _remaining_timeout(effective_deadline)
    if rem <= 0:
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=False,
            duration_seconds=round(time.monotonic() - start, 3),
            warnings=["Batas waktu inspeksi TLS tercapai setelah resolusi DNS."],
            error_message="Batas waktu inspeksi TLS habis sebelum koneksi TCP dimulai.",
        )

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((pinned_ip, port), timeout=rem) as raw_sock:
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelledError("Inspeksi TLS dibatalkan sebelum handshake TLS.")
            hs_rem = _remaining_timeout(effective_deadline)
            if hs_rem <= 0:
                return ToolExecutionResult(
                    tool_name=TOOL_NAME,
                    tool_version="builtin-1.0",
                    success=False,
                    duration_seconds=round(time.monotonic() - start, 3),
                    warnings=["Batas waktu inspeksi TLS tercapai sebelum handshake TLS."],
                    error_message="Batas waktu inspeksi TLS habis sebelum handshake TLS.",
                )
            raw_sock.settimeout(hs_rem)
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                tls_version = tls_sock.version()
                cipher_info = tls_sock.cipher()
                cipher_name = cipher_info[0] if cipher_info else None
                cert_der = tls_sock.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as exc:
        verified = False
        findings.append(
            create_finding(
                title="TLS Certificate Verification Failure",
                category="tls",
                detection_method="x509_certificate_inspection",
                affected_asset=host,
                location=f"{host}:{port}",
                discovery_tool=TOOL_NAME,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                evidence=str(exc),
                description="Sertifikat TLS tidak lolos validasi rantai kepercayaan atau hostname.",
                impact="Pengguna rentan terhadap serangan man-in-the-middle (MITM).",
                remediation="Gunakan sertifikat valid dari CA tepercaya yang cocok dengan hostname target.",
                cwe_ids=["CWE-295"],
                raw_metadata={
                    "certificate_verification_result": "failed",
                    "port": port,
                },
            )
        )
        # Retrieve certificate metadata read-only using the same pinned IP (never sends app data)
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError(
                "Inspeksi TLS dibatalkan sebelum verifikasi ulang sertifikat."
            ) from exc
        fb_rem = _remaining_timeout(effective_deadline)
        if fb_rem <= 0:
            warnings.append(
                "Batas waktu inspeksi TLS tercapai; inspeksi detail sertifikat lanjutan dilewati."
            )
        else:
            try:
                unverified_ctx = ssl.create_default_context()
                unverified_ctx.check_hostname = False
                unverified_ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((pinned_ip, port), timeout=fb_rem) as raw_sock:
                    if cancel_event is not None and cancel_event.is_set():
                        raise ScanCancelledError(
                            "Inspeksi TLS dibatalkan sebelum handshake sertifikat lanjutan."
                        ) from exc
                    fb_hs_rem = _remaining_timeout(effective_deadline)
                    if fb_hs_rem <= 0:
                        warnings.append(
                            "Batas waktu inspeksi TLS tercapai sebelum handshake sertifikat lanjutan."
                        )
                    else:
                        raw_sock.settimeout(fb_hs_rem)
                        with unverified_ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                            tls_version = tls_sock.version()
                            cipher_info = tls_sock.cipher()
                            cipher_name = cipher_info[0] if cipher_info else None
                            cert_der = tls_sock.getpeercert(binary_form=True)
            except OSError:
                pass
    except (OSError, ssl.SSLError) as exc:
        return ToolExecutionResult(
            tool_name=TOOL_NAME,
            tool_version="builtin-1.0",
            success=False,
            duration_seconds=round(time.monotonic() - start, 3),
            error_message=f"Tidak dapat menyelesaikan handshake TLS ke {host}:{port}: {exc}",
        )

    # Check negotiated TLS protocol version (single default-context handshake only)
    verify_result = "verified" if verified else "failed"
    if tls_version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}:
        findings.append(
            create_finding(
                title=f"Deprecated TLS Protocol Negotiated ({tls_version})",
                category="tls",
                detection_method="tls_socket_handshake",
                affected_asset=host,
                location=f"{host}:{port}",
                discovery_tool=TOOL_NAME,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                evidence=f"Protokol dinegosiasikan: {tls_version}, Cipher: {cipher_name}",
                description=(
                    f"Server menegosiasikan protokol TLS usang ({tls_version}) pada koneksi ini. "
                    "Catatan: handshake default SSL context hanya membuktikan protokol yang "
                    "dinegosiasikan pada satu koneksi dan tidak mengenumerasi seluruh versi TLS server."
                ),
                impact="Protokol lama memiliki kelemahan kriptografi dan tidak lagi sesuai standar modern.",
                remediation="Nonaktifkan SSL/TLS 1.0/1.1 dan aktifkan hanya TLS 1.2 serta TLS 1.3.",
                cwe_ids=["CWE-326", "CWE-327"],
                raw_metadata={
                    "negotiated_protocol": tls_version,
                    "cipher": cipher_name,
                    "certificate_verification_result": verify_result,
                    "enumerates_all_protocols": False,
                    "port": port,
                },
            )
        )

    if cert_der:
        cert = x509.load_der_x509_certificate(cert_der)
        now = datetime.now(UTC)
        not_after = cert.not_valid_after_utc
        not_before = cert.not_valid_before_utc
        days_left = (not_after - now).days

        if not_after < now:
            cert_validity = "expired"
            findings.append(
                create_finding(
                    title="Expired TLS Certificate",
                    category="tls",
                    detection_method="x509_certificate_inspection",
                    affected_asset=host,
                    location=f"{host}:{port}",
                    discovery_tool=TOOL_NAME,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    evidence=f"not_valid_after: {not_after.isoformat()}",
                    description="Sertifikat TLS telah kedaluwarsa.",
                    impact="Browser menolak koneksi atau pengguna mengabaikan peringatan keamanan.",
                    remediation="Perbarui sertifikat TLS segera dan aktifkan rotasi otomatis.",
                    cwe_ids=["CWE-295"],
                    raw_metadata={
                        "certificate_validity": cert_validity,
                        "not_before": not_before.isoformat(),
                        "not_after": not_after.isoformat(),
                        "days_left": days_left,
                        "certificate_verification_result": verify_result,
                        "port": port,
                    },
                )
            )
        elif days_left <= 30:
            cert_validity = "expiring_soon"
            findings.append(
                create_finding(
                    title=f"TLS Certificate Expiring Soon ({days_left} days left)",
                    category="tls",
                    detection_method="x509_certificate_inspection",
                    affected_asset=host,
                    location=f"{host}:{port}",
                    discovery_tool=TOOL_NAME,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    evidence=f"not_valid_after: {not_after.isoformat()} ({days_left} hari lagi)",
                    description="Masa berlaku sertifikat TLS akan berakhir dalam 30 hari.",
                    impact="Berisiko menyebabkan gangguan layanan dan peringatan browser.",
                    remediation="Jadwalkan pembaruan sertifikat TLS sebelum kedaluwarsa.",
                    cwe_ids=["CWE-295"],
                    raw_metadata={
                        "certificate_validity": cert_validity,
                        "not_before": not_before.isoformat(),
                        "not_after": not_after.isoformat(),
                        "days_left": days_left,
                        "certificate_verification_result": verify_result,
                        "port": port,
                    },
                )
            )
        else:
            cert_validity = "valid"

        if not_before > now:
            cert_validity = "not_yet_valid"
            findings.append(
                create_finding(
                    title="TLS Certificate Not Yet Valid",
                    category="tls",
                    detection_method="x509_certificate_inspection",
                    affected_asset=host,
                    location=f"{host}:{port}",
                    discovery_tool=TOOL_NAME,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    evidence=f"not_valid_before: {not_before.isoformat()}",
                    description="Tanggal mulai berlaku sertifikat TLS berada di masa depan.",
                    impact="Klien akan menolak koneksi karena sertifikat belum valid.",
                    remediation="Periksa sinkronisasi waktu server (NTP) dan masa berlaku sertifikat.",
                    cwe_ids=["CWE-295"],
                    raw_metadata={
                        "certificate_validity": cert_validity,
                        "not_before": not_before.isoformat(),
                        "not_after": not_after.isoformat(),
                        "certificate_verification_result": verify_result,
                        "port": port,
                    },
                )
            )

        sig_alg = cert.signature_hash_algorithm
        sig_alg_name = sig_alg.name.lower() if sig_alg is not None else None
        if sig_alg is not None and sig_alg_name in {"md5", "sha1"}:
            findings.append(
                create_finding(
                    title=f"Weak TLS Certificate Signature Algorithm ({sig_alg.name.upper()})",
                    category="tls",
                    detection_method="x509_certificate_inspection",
                    affected_asset=host,
                    location=f"{host}:{port}",
                    discovery_tool=TOOL_NAME,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    evidence=f"Signature hash algorithm: {sig_alg.name}",
                    description=f"Sertifikat ditandatangani menggunakan algoritma lemah ({sig_alg.name}).",
                    impact="Rentan terhadap serangan kolisi hash.",
                    remediation="Terbitkan ulang sertifikat menggunakan SHA-256 atau lebih kuat.",
                    cwe_ids=["CWE-327"],
                    raw_metadata={
                        "signature_algorithm": sig_alg_name,
                        "certificate_verification_result": verify_result,
                        "port": port,
                    },
                )
            )

        pub_key = cert.public_key()
        pub_key_type = type(pub_key).__name__
        pub_key_size: int | None = None
        if isinstance(pub_key, rsa.RSAPublicKey):
            pub_key_type = "RSA"
            pub_key_size = pub_key.key_size
            if pub_key.key_size < 2048:
                findings.append(
                    create_finding(
                        title=f"Weak RSA Certificate Key Size ({pub_key.key_size} bits)",
                        category="tls",
                        detection_method="x509_certificate_inspection",
                        affected_asset=host,
                        location=f"{host}:{port}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        evidence=f"RSA key size: {pub_key.key_size} bit",
                        description="Panjang kunci RSA kurang dari 2048 bit.",
                        impact="Keamanan kriptografi asimetris tidak memadai.",
                        remediation="Gunakan minimal kunci RSA 2048-bit (disarankan 3072/4096-bit) atau ECDSA P-256.",
                        cwe_ids=["CWE-326"],
                        raw_metadata={
                            "public_key_type": pub_key_type,
                            "public_key_size": pub_key_size,
                            "certificate_verification_result": verify_result,
                            "port": port,
                        },
                    )
                )
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            pub_key_type = "ECDSA"
            pub_key_size = pub_key.key_size
            if pub_key.key_size < 224:
                findings.append(
                    create_finding(
                        title=f"Weak ECDSA Certificate Key Size ({pub_key.key_size} bits)",
                        category="tls",
                        detection_method="x509_certificate_inspection",
                        affected_asset=host,
                        location=f"{host}:{port}",
                        discovery_tool=TOOL_NAME,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        evidence=f"EC key size: {pub_key.key_size} bit",
                        description="Panjang kunci ECDSA kurang dari 224 bit.",
                        impact="Kekuatan kriptografi berada di bawah standar keamanan modern.",
                        remediation="Gunakan kurva ECDSA minimal P-256 (secp256r1).",
                        cwe_ids=["CWE-326"],
                        raw_metadata={
                            "public_key_type": pub_key_type,
                            "public_key_size": pub_key_size,
                            "certificate_verification_result": verify_result,
                            "port": port,
                        },
                    )
                )

        if verified and tls_version:
            findings.append(
                create_finding(
                    title=f"TLS Handshake Observed ({tls_version})",
                    category="tls",
                    detection_method="tls_socket_handshake",
                    affected_asset=host,
                    location=f"{host}:{port}",
                    discovery_tool=TOOL_NAME,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    evidence=f"Protocol={tls_version}, Cipher={cipher_name}, Expires={not_after.date().isoformat()}",
                    description=(
                        f"Koneksi handshake TLS menggunakan default SSL context menegosiasikan {tls_version}. "
                        "Hasil ini hanya membuktikan protokol yang berhasil dinegosiasikan pada koneksi ini "
                        "dan tidak berarti ANTXS telah memeriksa seluruh versi TLS yang didukung server."
                    ),
                    impact="Observasi informasional untuk inventarisasi kriptografi.",
                    remediation="Pertahankan dukungan TLS 1.2/1.3 dengan cipher suite AEAD modern.",
                    cwe_ids=[],
                    raw_metadata={
                        "negotiated_protocol": tls_version,
                        "cipher": cipher_name,
                        "certificate_validity": cert_validity,
                        "not_before": not_before.isoformat(),
                        "not_after": not_after.isoformat(),
                        "signature_algorithm": sig_alg_name,
                        "public_key_type": pub_key_type,
                        "public_key_size": pub_key_size,
                        "certificate_verification_result": verify_result,
                        "enumerates_all_protocols": False,
                        "port": port,
                    },
                )
            )

    return ToolExecutionResult(
        tool_name=TOOL_NAME,
        tool_version="builtin-1.0",
        success=True,
        duration_seconds=round(time.monotonic() - start, 3),
        findings=findings,
        warnings=warnings,
        metadata={"tls_version": tls_version, "cipher": cipher_name, "verified": verified},
    )
