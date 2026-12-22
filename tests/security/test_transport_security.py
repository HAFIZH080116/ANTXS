"""End-to-end local security tests for ScopedHTTPTransport and bounded DNS pinning.

All tests run strictly against ephemeral loopback servers and mocks (no external network).
"""

from __future__ import annotations

import datetime
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Iterable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpcore
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from antxs.core.exceptions import ScanCancelledError, ScopeError
from antxs.core.models import ScopeDefinition
from antxs.engines.web_passive import fetch_http_snapshot
from antxs.security.http_client import (
    MAX_CONCURRENT_DNS_LOOKUPS,
    AddrInfoResult,
    ScopedHTTPTransport,
    ScopePinnedNetworkBackend,
    check_http_stack_compatibility,
    create_scoped_http_transport,
    resolve_host_bounded,
)
from antxs.security.scope import ScopeManager


class _SpyBackend(httpcore.NetworkBackend):
    """Records every dialed host/port while delegating to real SyncBackend."""

    def __init__(self) -> None:
        self._inner = httpcore.SyncBackend()
        self.dialed: list[tuple[str, int]] = []

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        self.dialed.append((host, port))
        return self._inner.connect_tcp(
            host,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        raise AssertionError("connect_unix_socket must never be called")


def _generate_self_signed_cert(tmp_path: Path, hostname: str) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(hostname)]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "server.crt"
    key_path = tmp_path / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _start_server(
    handler_cls: type[BaseHTTPRequestHandler],
    *,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[ThreadingHTTPServer, threading.Thread, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, port


def _stop_server(server: ThreadingHTTPServer, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=2.0)


def _addrinfo(ip_str: str, port: int) -> AddrInfoResult:
    family = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
    sockaddr: tuple[Any, ...] = (
        (ip_str, port, 0, 0) if family == socket.AF_INET6 else (ip_str, port)
    )
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]


def test_http_client_uses_pinned_ip_and_preserves_host_header() -> None:
    received_hosts: list[str | None] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            received_hosts.append(self.headers.get("Host"))
            body = b"ok-pinned"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server, thread, port = _start_server(_Handler)
    try:
        spy = _SpyBackend()
        mgr = ScopeManager(ScopeDefinition(allow_internal=True))
        resolver_calls: list[str] = []

        def _fake_resolver(host: str, p: int) -> AddrInfoResult:
            resolver_calls.append(host)
            return _addrinfo("127.0.0.1", p)

        transport = create_scoped_http_transport(
            mgr,
            allow_internal=True,
            verify=False,
            inner_backend=spy,
            resolver=_fake_resolver,
        )
        assert isinstance(transport, ScopedHTTPTransport)
        assert isinstance(transport.network_backend, ScopePinnedNetworkBackend)
        assert transport.max_keepalive_connections == 0

        with httpx.Client(transport=transport, follow_redirects=False, trust_env=False) as client:
            resp = client.get(f"http://local-pin.example.test:{port}/hello?a=1")

        assert resp.status_code == 200
        assert resp.text == "ok-pinned"
        assert resp.url.host == "local-pin.example.test"
        assert resolver_calls == ["local-pin.example.test"]
        assert spy.dialed == [("127.0.0.1", port)]
        assert received_hosts == [f"local-pin.example.test:{port}"]
    finally:
        _stop_server(server, thread)


def test_tls_sni_and_host_preserved_while_dialing_pinned_ip(tmp_path: Path) -> None:
    hostname = "local-sni.example.test"
    cert_path, key_path = _generate_self_signed_cert(tmp_path, hostname)

    sni_names: list[str | None] = []
    received_hosts: list[str | None] = []

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    def _sni_cb(sock: ssl.SSLSocket, server_name: str | None, ctx: ssl.SSLContext) -> None:
        sni_names.append(server_name)

    server_ctx.sni_callback = _sni_cb

    client_ctx = ssl.create_default_context(cafile=str(cert_path))

    class _TlsHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            received_hosts.append(self.headers.get("Host"))
            body = b"tls-ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server, thread, port = _start_server(_TlsHandler, ssl_context=server_ctx)
    try:
        spy = _SpyBackend()
        mgr = ScopeManager(ScopeDefinition(allow_internal=True))
        transport = create_scoped_http_transport(
            mgr,
            allow_internal=True,
            verify=client_ctx,
            inner_backend=spy,
            resolver=lambda _h, p: _addrinfo("127.0.0.1", p),
        )
        with httpx.Client(transport=transport, follow_redirects=False, trust_env=False) as client:
            resp = client.get(f"https://{hostname}:{port}/sni-check")

        assert resp.status_code == 200
        assert resp.text == "tls-ok"
        assert spy.dialed == [("127.0.0.1", port)]
        assert sni_names == [hostname]
        assert received_hosts == [f"{hostname}:{port}"]
    finally:
        _stop_server(server, thread)


@pytest.mark.parametrize(
    "bad_ip",
    [
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
    ],
)
def test_metadata_ipv4_ipv6_and_mapped_rejected_even_with_allow_internal(bad_ip: str) -> None:
    mgr = ScopeManager()
    inner = MagicMock()
    backend = ScopePinnedNetworkBackend(
        mgr,
        allow_internal=True,
        inner=inner,
        resolver=lambda _h, p: _addrinfo(bad_ip, p),
    )

    with pytest.raises(ScopeError):
        backend.connect_tcp(bad_ip, 80)
    with pytest.raises(ScopeError):
        backend.connect_tcp("metadata-alias.example.test", 80)
    assert inner.connect_tcp.call_count == 0


def test_dns_rebinding_and_mixed_records_rejected_before_dial() -> None:
    mgr = ScopeManager()
    inner = MagicMock()
    inner.connect_tcp.return_value = MagicMock()

    sequence: list[AddrInfoResult] = [
        _addrinfo("93.184.216.34", 443),
        _addrinfo("fd00:ec2::254", 443),
        _addrinfo("93.184.216.34", 443) + _addrinfo("169.254.169.254", 443),
        _addrinfo("93.184.216.34", 443) + _addrinfo("::ffff:169.254.169.254", 443),
        _addrinfo("93.184.216.34", 443) + _addrinfo("10.0.0.5", 443),
    ]
    calls = {"idx": 0}

    def _seq_resolver(_h: str, _p: int) -> AddrInfoResult:
        res = sequence[calls["idx"]]
        calls["idx"] += 1
        return res

    backend = ScopePinnedNetworkBackend(
        mgr,
        allow_internal=False,
        inner=inner,
        resolver=_seq_resolver,
    )

    backend.connect_tcp("rebind.example.test", 443)
    assert inner.connect_tcp.call_count == 1
    assert inner.connect_tcp.call_args.args[0] == "93.184.216.34"

    for _ in range(4):
        with pytest.raises(ScopeError):
            backend.connect_tcp("rebind.example.test", 443)
    assert inner.connect_tcp.call_count == 1


@pytest.mark.parametrize(
    "redirect_location",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://evil.example.test/steal",
    ],
)
def test_out_of_scope_redirects_stopped_by_fetch_http_snapshot(redirect_location: str) -> None:
    class _RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", redirect_location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    server, thread, port = _start_server(_RedirectHandler)
    try:
        mgr = ScopeManager(
            ScopeDefinition(allow_internal=True, allowed_urls=[f"http://127.0.0.1:{port}/"])
        )
        target = mgr.validate_target(f"http://127.0.0.1:{port}/start", allow_internal=True)
        snap, warnings, err = fetch_http_snapshot(
            target,
            mgr,
            timeout=5.0,
            allow_internal=True,
        )
        assert err is None
        assert snap is not None
        assert snap.redirect_chain == []
        assert snap.final_url == f"http://127.0.0.1:{port}/start"
        assert any("Redirect dihentikan" in w for w in warnings)
    finally:
        _stop_server(server, thread)


def test_proxy_environment_variables_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    trap_hits = 0
    target_hits = 0

    class _TrapHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            nonlocal trap_hits
            trap_hits += 1
            self.send_response(502)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    class _TargetHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            nonlocal target_hits
            target_hits += 1
            body = b"direct-ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    trap_srv, trap_thr, trap_port = _start_server(_TrapHandler)
    tgt_srv, tgt_thr, tgt_port = _start_server(_TargetHandler)
    try:
        proxy_url = f"http://127.0.0.1:{trap_port}"
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
            monkeypatch.setenv(var, proxy_url)

        mgr = ScopeManager(
            ScopeDefinition(allow_internal=True, allowed_urls=[f"http://127.0.0.1:{tgt_port}/"])
        )
        target = mgr.validate_target(f"http://127.0.0.1:{tgt_port}/", allow_internal=True)
        snap, _warnings, err = fetch_http_snapshot(target, mgr, timeout=5.0, allow_internal=True)
        assert err is None
        assert snap is not None and snap.body == "direct-ok"

        # Even if caller forgets trust_env=False, ScopedHTTPTransport must ignore proxy env vars
        transport = create_scoped_http_transport(mgr, allow_internal=True, verify=False)
        with httpx.Client(transport=transport, trust_env=True) as client:
            resp = client.get(f"http://127.0.0.1:{tgt_port}/")
        assert resp.status_code == 200
        assert target_hits == 2
        assert trap_hits == 0
    finally:
        _stop_server(trap_srv, trap_thr)
        _stop_server(tgt_srv, tgt_thr)


def test_dns_timeout_fails_closed_and_semaphore_prevents_thread_buildup() -> None:
    release_evt = threading.Event()
    started_count = 0
    count_lock = threading.Lock()
    all_started = threading.Event()

    def _blocking_resolver(_h: str, p: int) -> AddrInfoResult:
        nonlocal started_count
        with count_lock:
            started_count += 1
            if started_count >= MAX_CONCURRENT_DNS_LOOKUPS:
                all_started.set()
        release_evt.wait(timeout=5.0)
        return _addrinfo("93.184.216.34", p)

    threads: list[threading.Thread] = []
    errors: list[BaseException] = []

    def _caller() -> None:
        try:
            resolve_host_bounded(
                "slow.example.test",
                443,
                timeout=0.2,
                resolver=_blocking_resolver,
            )
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    try:
        for _ in range(MAX_CONCURRENT_DNS_LOOKUPS):
            t = threading.Thread(target=_caller, daemon=True)
            t.start()
            threads.append(t)

        assert all_started.wait(timeout=2.0)
        for t in threads:
            t.join(timeout=1.5)
            assert not t.is_alive()

        assert len(errors) == MAX_CONCURRENT_DNS_LOOKUPS
        assert all(isinstance(e, ScopeError) and "Timeout" in str(e) for e in errors)

        # While the 4 timed-out workers have NOT returned, semaphore stays saturated (fail-closed)
        fifth_called = False

        def _fifth_resolver(_h: str, p: int) -> AddrInfoResult:
            nonlocal fifth_called
            fifth_called = True
            return _addrinfo("93.184.216.34", p)

        start = time.monotonic()
        with pytest.raises(ScopeError, match="konkuren"):
            resolve_host_bounded("extra.example.test", 443, timeout=1.0, resolver=_fifth_resolver)
        assert time.monotonic() - start < 0.5
        assert fifth_called is False
    finally:
        release_evt.set()
        # Allow daemon worker threads to finish and release semaphore slots cleanly
        deadline = time.monotonic() + 2.0
        recovered = False
        while time.monotonic() < deadline:
            try:
                res = resolve_host_bounded(
                    "ok.example.test",
                    443,
                    timeout=0.5,
                    resolver=lambda _h, p: _addrinfo("93.184.216.34", p),
                )
                assert str(ipaddress.ip_address(res[0][4][0])) == "93.184.216.34"
                recovered = True
                break
            except ScopeError:
                time.sleep(0.05)
        assert recovered is True


def test_dns_resolution_respects_cancel_event() -> None:
    release_evt = threading.Event()
    started_evt = threading.Event()
    cancel_evt = threading.Event()

    def _slow_resolver(_h: str, p: int) -> AddrInfoResult:
        started_evt.set()
        release_evt.wait(timeout=5.0)
        return _addrinfo("93.184.216.34", p)

    def _trigger_cancel() -> None:
        started_evt.wait(timeout=1.0)
        time.sleep(0.08)
        cancel_evt.set()

    canceller = threading.Thread(target=_trigger_cancel, daemon=True)
    canceller.start()
    try:
        start = time.monotonic()
        with pytest.raises(ScanCancelledError):
            resolve_host_bounded(
                "cancel.example.test",
                443,
                timeout=5.0,
                cancel_event=cancel_evt,
                resolver=_slow_resolver,
            )
        assert time.monotonic() - start < 1.5
    finally:
        release_evt.set()
        canceller.join(timeout=1.0)
        # Wait until semaphore slot is returned before moving to next test
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                resolve_host_bounded(
                    "ok.example.test",
                    443,
                    timeout=0.5,
                    resolver=lambda _h, p: _addrinfo("93.184.216.34", p),
                )
                break
            except ScopeError:
                time.sleep(0.05)


def test_malformed_dns_and_unix_socket_and_compatibility_fail_closed() -> None:
    mgr = ScopeManager(ScopeDefinition(allow_internal=True))
    inner = MagicMock()

    # Empty, malformed, and invalid IP DNS records must fail closed
    for bad_result in ([], [()], [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", 80))]):
        backend = ScopePinnedNetworkBackend(
            mgr,
            allow_internal=False,
            inner=inner,
            resolver=lambda _h, _p, r=bad_result: r,
        )
        with pytest.raises(ScopeError):
            backend.connect_tcp("broken.example.test", 80)

    # UNIX socket connections must always be rejected
    backend_unix = ScopePinnedNetworkBackend(mgr, allow_internal=True, inner=inner)
    with pytest.raises(ScopeError, match="UNIX socket"):
        backend_unix.connect_unix_socket("/var/run/docker.sock")

    # Fail-fast compatibility checks for untested httpx/httpcore versions or missing API
    check_http_stack_compatibility()
    with (
        patch.object(httpx, "__version__", "0.29.0"),
        pytest.raises(RuntimeError, match="httpx"),
    ):
        check_http_stack_compatibility()
    with (
        patch.object(httpx, "__version__", "0.27.9"),
        pytest.raises(RuntimeError, match="httpx"),
    ):
        check_http_stack_compatibility()
    with (
        patch.object(httpcore, "__version__", "1.1.0"),
        pytest.raises(RuntimeError, match="httpcore"),
    ):
        check_http_stack_compatibility()
    with (
        patch.object(httpcore, "__version__", "not-a-version"),
        pytest.raises(RuntimeError, match="versi"),
    ):
        check_http_stack_compatibility()
    with (
        patch("antxs.security.http_client.inspect.signature") as mock_sig,
        pytest.raises(RuntimeError, match="network_backend"),
    ):
        mock_sig.return_value.parameters = {}
        check_http_stack_compatibility()


def test_dns_cancellation_race_prevents_tcp_connect() -> None:
    mgr = ScopeManager()
    inner = MagicMock()
    cancel_evt = threading.Event()

    def _cancel_then_return(_h: str, p: int) -> AddrInfoResult:
        cancel_evt.set()
        return _addrinfo("93.184.216.34", p)

    backend = ScopePinnedNetworkBackend(
        mgr,
        allow_internal=False,
        cancel_event=cancel_evt,
        inner=inner,
        resolver=_cancel_then_return,
    )

    with pytest.raises(ScanCancelledError):
        backend.connect_tcp("race.example.test", 443)
    assert cancel_evt.is_set()
    assert inner.connect_tcp.call_count == 0


@pytest.mark.parametrize(
    ("core_exc", "expected_exc"),
    [
        (httpcore.UnsupportedProtocol("bad scheme"), httpx.UnsupportedProtocol),
        (httpcore.ProxyError("proxy rejected"), httpx.ProxyError),
        (ScopeError("blocked by scope"), ScopeError),
        (ScanCancelledError("cancelled"), ScanCancelledError),
    ],
)
def test_httpcore_exception_mapping_and_security_passthrough(
    core_exc: Exception,
    expected_exc: type[Exception],
) -> None:
    mgr = ScopeManager()
    transport = create_scoped_http_transport(mgr, allow_internal=False)
    try:
        req = httpx.Request("GET", "https://example.test/")
        with (
            patch.object(transport._pool, "handle_request", side_effect=core_exc),
            pytest.raises(expected_exc) as exc_info,
        ):
            transport.handle_request(req)
        if issubclass(expected_exc, httpx.HTTPError):
            assert isinstance(exc_info.value, httpx.RequestError)
            assert exc_info.value.request is req
    finally:
        transport.close()
