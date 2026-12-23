"""Unit tests for built-in TLS engine categories, detection methods, and metadata."""

from __future__ import annotations

import datetime
import socket
import ssl
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from antxs.core.models import ResolvedTarget, Severity, TargetType
from antxs.engines.tls_engine import run_tls_inspection


def _build_cert_der(
    *,
    days_before: int = 1,
    days_after: int = 90,
    key_size: int = 2048,
) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=days_before))
        .not_valid_after(now + datetime.timedelta(days=days_after))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _mock_tls_connection(
    *, version: str, cipher: tuple[str, str, int], cert_der: bytes
) -> tuple[MagicMock, MagicMock]:
    raw_sock = MagicMock()
    raw_sock.__enter__.return_value = raw_sock

    tls_sock = MagicMock()
    tls_sock.__enter__.return_value = tls_sock
    tls_sock.version.return_value = version
    tls_sock.cipher.return_value = cipher
    tls_sock.getpeercert.return_value = cert_der

    ssl_ctx = MagicMock()
    ssl_ctx.wrap_socket.return_value = tls_sock
    return raw_sock, ssl_ctx


def test_builtin_tls_verified_handshake_metadata_and_disclaimer() -> None:
    cert_der = _build_cert_der(days_after=90, key_size=2048)
    raw_sock, ssl_ctx = _mock_tls_connection(
        version="TLSv1.3",
        cipher=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
        cert_der=cert_der,
    )
    target = ResolvedTarget(
        raw_input="https://example.test:443/",
        normalized="https://example.test:443/",
        target_type=TargetType.URL,
        scheme="https",
        host="example.test",
        port=443,
    )

    with (
        patch("antxs.engines.tls_engine.ssl.create_default_context", return_value=ssl_ctx),
        patch("antxs.engines.tls_engine.socket.create_connection", return_value=raw_sock),
        patch(
            "antxs.engines.tls_engine.resolve_host_bounded",
            return_value=[
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    ("8.8.8.8", 0),
                )
            ],
        ),
    ):
        res = run_tls_inspection(target, timeout=5.0)

    assert res.success is True
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.category == "tls"
    assert f.detection_method == "tls_socket_handshake"
    assert f.severity == Severity.INFORMATIONAL
    assert f.raw_metadata["negotiated_protocol"] == "TLSv1.3"
    assert f.raw_metadata["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert f.raw_metadata["certificate_validity"] == "valid"
    assert f.raw_metadata["signature_algorithm"] == "sha256"
    assert f.raw_metadata["public_key_type"] == "RSA"
    assert f.raw_metadata["public_key_size"] == 2048
    assert f.raw_metadata["certificate_verification_result"] == "verified"
    assert f.raw_metadata["enumerates_all_protocols"] is False
    assert "tidak berarti antxs telah memeriksa seluruh versi tls" in f.description.lower()


def test_builtin_tls_deprecated_handshake_and_cert_findings_methods() -> None:
    # Weak 1024-bit RSA expired cert; SHA-1 signature branch is mocked because
    # cryptography 49 refuses to sign new X.509 certificates with SHA-1.
    cert_der = _build_cert_der(days_before=30, days_after=-1, key_size=1024)
    real_cert = x509.load_der_x509_certificate(cert_der)
    mock_cert = MagicMock()
    mock_cert.not_valid_before_utc = real_cert.not_valid_before_utc
    mock_cert.not_valid_after_utc = real_cert.not_valid_after_utc
    mock_cert.public_key.return_value = real_cert.public_key()
    mock_sig_alg = MagicMock()
    mock_sig_alg.name = "sha1"
    mock_cert.signature_hash_algorithm = mock_sig_alg

    raw_sock, ssl_ctx = _mock_tls_connection(
        version="TLSv1.1",
        cipher=("AES128-SHA", "TLSv1.1", 128),
        cert_der=cert_der,
    )
    target = ResolvedTarget(
        raw_input="https://legacy.example.test:8443/",
        normalized="https://legacy.example.test:8443/",
        target_type=TargetType.URL,
        scheme="https",
        host="legacy.example.test",
        port=8443,
    )

    with (
        patch("antxs.engines.tls_engine.ssl.create_default_context", return_value=ssl_ctx),
        patch("antxs.engines.tls_engine.socket.create_connection", return_value=raw_sock),
        patch(
            "antxs.engines.tls_engine.resolve_host_bounded",
            return_value=[
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    ("8.8.8.8", 0),
                )
            ],
        ),
        patch("antxs.engines.tls_engine.x509.load_der_x509_certificate", return_value=mock_cert),
    ):
        res = run_tls_inspection(target, timeout=5.0)

    assert res.success is True
    assert all(f.category == "tls" for f in res.findings)

    by_title = {f.title: f for f in res.findings}
    dep = by_title["Deprecated TLS Protocol Negotiated (TLSv1.1)"]
    assert dep.detection_method == "tls_socket_handshake"
    assert dep.raw_metadata["negotiated_protocol"] == "TLSv1.1"
    assert dep.raw_metadata["enumerates_all_protocols"] is False
    assert "tidak mengenumerasi seluruh versi tls" in dep.description.lower()

    exp = by_title["Expired TLS Certificate"]
    assert exp.detection_method == "x509_certificate_inspection"
    assert exp.raw_metadata["certificate_validity"] == "expired"

    sig = by_title["Weak TLS Certificate Signature Algorithm (SHA1)"]
    assert sig.detection_method == "x509_certificate_inspection"
    assert sig.raw_metadata["signature_algorithm"] == "sha1"

    weak_key = by_title["Weak RSA Certificate Key Size (1024 bits)"]
    assert weak_key.detection_method == "x509_certificate_inspection"
    assert weak_key.raw_metadata["public_key_type"] == "RSA"
    assert weak_key.raw_metadata["public_key_size"] == 1024


def test_builtin_tls_verification_failure_uses_x509_method(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=5))
        .sign(key, hashes.SHA256())
    )
    cert_file = tmp_path / "cert.tmp"
    key_file = tmp_path / "key.tmp"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]

    def serve_twice() -> None:
        try:
            for _ in range(2):
                conn, _ = srv.accept()
                try:
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except OSError:
                    pass
                finally:
                    conn.close()
        finally:
            srv.close()

    thread = threading.Thread(target=serve_twice, daemon=True)
    thread.start()
    target = ResolvedTarget(
        raw_input=f"https://127.0.0.1:{port}/",
        normalized=f"https://127.0.0.1:{port}/",
        target_type=TargetType.URL,
        scheme="https",
        host="127.0.0.1",
        port=port,
        is_internal=True,
    )
    res = run_tls_inspection(target, timeout=5.0)
    thread.join(timeout=3)

    assert res.success is True
    assert all(f.category == "tls" for f in res.findings)
    ver_fail = next(f for f in res.findings if "Verification Failure" in f.title)
    assert ver_fail.detection_method == "x509_certificate_inspection"
    assert ver_fail.raw_metadata["certificate_verification_result"] == "failed"
    exp_soon = next(f for f in res.findings if "Expiring Soon" in f.title)
    assert exp_soon.detection_method == "x509_certificate_inspection"
    assert exp_soon.raw_metadata["certificate_validity"] == "expiring_soon"
