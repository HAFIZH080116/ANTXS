"""DNS-rebinding-resistant httpx transport using public httpcore APIs and bounded DNS resolution.

Verified dependency compatibility:
- httpx: >=0.28.0,<0.29.0 (tested with 0.28.1)
- httpcore: >=1.0.0,<1.1.0 (tested with 1.0.9)

DNS timeout & thread-safety note:
Python stdlib ``socket.getaddrinfo()`` is blocking inside libc and cannot be forcibly
interrupted from another Python thread. To prevent scans from hanging and to prevent
unbounded resolver-thread accumulation, DNS lookups run in daemon threads guarded by
a module-level ``BoundedSemaphore(MAX_CONCURRENT_DNS_LOOKUPS)``. A slot is released ONLY
when the worker thread actually exits (never when the caller times out). Wait loops
poll ``cancel_event`` and enforce ``dns_timeout``, failing closed on timeout,
cancellation, exhaustion, DNS errors, empty results, or invalid/disallowed IPs.
"""

from __future__ import annotations

import inspect
import ipaddress
import re
import socket
import ssl
import threading
import time
import typing
from collections.abc import Callable, Iterator

import httpcore
import httpx

from antxs.core.exceptions import ScanCancelledError, ScopeError
from antxs.security.scope import ScopeManager

DEFAULT_DNS_TIMEOUT = 5.0
MAX_CONCURRENT_DNS_LOOKUPS = 4
TESTED_HTTPX_RANGE = ">=0.28.0,<0.29.0"
TESTED_HTTPCORE_RANGE = ">=1.0.0,<1.1.0"

_DNS_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENT_DNS_LOOKUPS)
_VERSION_PREFIX_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?")

AddrInfoResult = list[tuple[typing.Any, typing.Any, typing.Any, typing.Any, tuple[typing.Any, ...]]]
ResolverFn = Callable[[str, int], AddrInfoResult]


def _parse_version_tuple(raw: str) -> tuple[int, int, int]:
    match = _VERSION_PREFIX_RE.match(raw.strip())
    if not match:
        raise RuntimeError(f"Format versi library HTTP tidak dikenali: {raw!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def check_http_stack_compatibility() -> None:
    """Fail fast if installed httpx/httpcore versions or public APIs are incompatible."""
    hx_ver = _parse_version_tuple(getattr(httpx, "__version__", ""))
    hc_ver = _parse_version_tuple(getattr(httpcore, "__version__", ""))

    if not ((0, 28, 0) <= hx_ver < (0, 29, 0)):
        raise RuntimeError(
            f"Versi httpx {httpx.__version__} di luar rentang yang diuji ({TESTED_HTTPX_RANGE})."
        )
    if not ((1, 0, 0) <= hc_ver < (1, 1, 0)):
        raise RuntimeError(
            f"Versi httpcore {httpcore.__version__} di luar rentang yang diuji ({TESTED_HTTPCORE_RANGE})."
        )
    if not hasattr(httpx, "create_ssl_context"):
        raise RuntimeError("API publik httpx.create_ssl_context tidak tersedia.")
    if not hasattr(httpcore, "NetworkBackend") or not hasattr(httpcore, "SyncBackend"):
        raise RuntimeError("API publik httpcore.NetworkBackend/SyncBackend tidak tersedia.")
    sig = inspect.signature(httpcore.ConnectionPool.__init__)
    if "network_backend" not in sig.parameters:
        raise RuntimeError("httpcore.ConnectionPool tidak mendukung parameter 'network_backend'.")


def resolve_host_bounded(
    host: str,
    port: int,
    *,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    cancel_event: threading.Event | None = None,
    resolver: ResolverFn | None = None,
) -> AddrInfoResult:
    """Resolve DNS using a semaphore-bounded daemon worker with explicit timeout & cancellation."""
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Pemindaian dibatalkan sebelum resolusi DNS.")
    if timeout <= 0:
        raise ScopeError("Batas waktu resolusi DNS harus lebih besar dari 0 detik.")

    if not _DNS_SEMAPHORE.acquire(blocking=False):
        raise ScopeError(
            "Batas resolusi DNS konkuren tercapai; koneksi ditolak (fail-closed) "
            "untuk mencegah penumpukan thread resolver."
        )

    done = threading.Event()
    result_box: list[AddrInfoResult] = []
    error_box: list[BaseException] = []
    fn: ResolverFn = (
        resolver
        if resolver is not None
        else (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    )

    def _worker() -> None:
        try:
            result_box.append(fn(host, port))
        except BaseException as exc:  # noqa: BLE001 — re-raised or converted to fail-closed error
            error_box.append(exc)
        finally:
            # Release slot ONLY when libc getaddrinfo actually returns.
            done.set()
            _DNS_SEMAPHORE.release()

    worker = threading.Thread(target=_worker, name="antxs-dns-resolver", daemon=True)
    worker.start()

    deadline = time.monotonic() + timeout
    while not done.is_set():
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Resolusi DNS dibatalkan oleh pengguna.")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ScopeError(f"Timeout resolusi DNS ({timeout:.1f}s) untuk {host} (fail-closed).")
        done.wait(timeout=min(0.05, remaining))

    if error_box:
        err = error_box[0]
        raise ScopeError(f"Resolusi DNS gagal untuk {host}: {err}") from err
    if not result_box:
        raise ScopeError(f"Resolusi DNS tidak mengembalikan hasil untuk {host}.")
    return result_box[0]


class ScopePinnedNetworkBackend(httpcore.NetworkBackend):
    """Resolves DNS once at TCP connect time, validates every IP, and dials only the validated IP.

    Because httpcore runs TLS negotiation (`start_tls`) on the returned stream using the
    original hostname, both TLS SNI/certificate verification and HTTP Host headers remain intact.
    """

    def __init__(
        self,
        scope_manager: ScopeManager,
        *,
        allow_internal: bool = False,
        dns_timeout: float = DEFAULT_DNS_TIMEOUT,
        cancel_event: threading.Event | None = None,
        inner: httpcore.NetworkBackend | None = None,
        resolver: ResolverFn | None = None,
    ) -> None:
        self._inner = inner if inner is not None else httpcore.SyncBackend()
        self._scope_manager = scope_manager
        self._allow_internal = allow_internal
        self._dns_timeout = max(0.05, min(dns_timeout, 15.0))
        self._cancel_event = cancel_event
        self._resolver = resolver

    def _resolve_and_validate(self, host: str, port: int) -> str:
        clean_host = host.strip().strip("[]").lower().rstrip(".")
        if not clean_host:
            raise ScopeError("Hostname koneksi kosong.")

        # Literal IP address (IPv4, IPv6, or IPv4-mapped IPv6)
        try:
            ip_obj = ipaddress.ip_address(clean_host)
        except ValueError:
            ip_obj = None

        if ip_obj is not None:
            self._scope_manager._check_ip_policy(ip_obj, allow_internal=self._allow_internal)
            return str(ip_obj)

        if clean_host == "localhost":
            if not self._allow_internal:
                raise ScopeError("Koneksi menuju localhost diblokir secara default.")
            return "127.0.0.1"

        infos = resolve_host_bounded(
            clean_host,
            port,
            timeout=self._dns_timeout,
            cancel_event=self._cancel_event,
            resolver=self._resolver,
        )

        validated_ips: list[str] = []
        for info in infos:
            try:
                addr_str = str(info[4][0])
                resolved_ip = ipaddress.ip_address(addr_str)
            except (IndexError, TypeError, ValueError) as exc:
                raise ScopeError(
                    f"Hasil resolusi DNS tidak valid untuk {clean_host} (fail-closed)."
                ) from exc
            # Fail closed if ANY resolved record points to metadata or disallowed internal IP
            self._scope_manager._check_ip_policy(resolved_ip, allow_internal=self._allow_internal)
            if addr_str not in validated_ips:
                validated_ips.append(addr_str)

        if not validated_ips:
            raise ScopeError(f"Tidak ada alamat IP valid yang teresolusi untuk {clean_host}.")
        return validated_ips[0]

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> httpcore.NetworkStream:
        if self._cancel_event is not None and self._cancel_event.is_set():
            raise ScanCancelledError("Koneksi dibatalkan oleh pengguna.")
        pinned_ip = self._resolve_and_validate(host, port)
        if self._cancel_event is not None and self._cancel_event.is_set():
            raise ScanCancelledError("Koneksi dibatalkan setelah resolusi DNS.")
        return self._inner.connect_tcp(
            pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> httpcore.NetworkStream:
        raise ScopeError("Koneksi UNIX socket tidak diizinkan oleh kebijakan scope HTTP ANTXS.")


class _CoreResponseStream(httpx.SyncByteStream):
    def __init__(self, core_resp: httpcore.Response) -> None:
        self._core_resp = core_resp

    def __iter__(self) -> Iterator[bytes]:
        yield from self._core_resp.iter_stream()

    def close(self) -> None:
        self._core_resp.close()


class ScopedHTTPTransport(httpx.BaseTransport):
    """Public-API httpx transport backed by httpcore.ConnectionPool with ScopePinnedNetworkBackend."""

    def __init__(
        self,
        scope_manager: ScopeManager,
        *,
        allow_internal: bool = False,
        verify: bool | ssl.SSLContext = True,
        dns_timeout: float = DEFAULT_DNS_TIMEOUT,
        cancel_event: threading.Event | None = None,
        inner_backend: httpcore.NetworkBackend | None = None,
        resolver: ResolverFn | None = None,
    ) -> None:
        check_http_stack_compatibility()
        ssl_context = (
            verify
            if isinstance(verify, ssl.SSLContext)
            else httpx.create_ssl_context(verify=verify, trust_env=False)
        )
        self.network_backend = ScopePinnedNetworkBackend(
            scope_manager,
            allow_internal=allow_internal,
            dns_timeout=dns_timeout,
            cancel_event=cancel_event,
            inner=inner_backend,
            resolver=resolver,
        )
        self.max_keepalive_connections = 0
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            max_connections=4,
            max_keepalive_connections=0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=self.network_backend,
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        core_req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        try:
            core_resp = self._pool.handle_request(core_req)
        except httpcore.UnsupportedProtocol as exc:
            raise httpx.UnsupportedProtocol(str(exc), request=request) from exc
        except httpcore.ProxyError as exc:
            raise httpx.ProxyError(str(exc), request=request) from exc
        except httpcore.ConnectTimeout as exc:
            raise httpx.ConnectTimeout(str(exc), request=request) from exc
        except httpcore.ReadTimeout as exc:
            raise httpx.ReadTimeout(str(exc), request=request) from exc
        except httpcore.ConnectError as exc:
            raise httpx.ConnectError(str(exc), request=request) from exc
        except httpcore.ProtocolError as exc:
            raise httpx.ProtocolError(str(exc), request=request) from exc
        except httpcore.TimeoutException as exc:
            raise httpx.TimeoutException(str(exc), request=request) from exc
        except httpcore.NetworkError as exc:
            raise httpx.NetworkError(str(exc), request=request) from exc

        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=_CoreResponseStream(core_resp),
            extensions=core_resp.extensions,
            request=request,
        )

    def close(self) -> None:
        self._pool.close()


def create_scoped_http_transport(
    scope_manager: ScopeManager,
    *,
    allow_internal: bool = False,
    verify: bool | ssl.SSLContext = True,
    dns_timeout: float = DEFAULT_DNS_TIMEOUT,
    cancel_event: threading.Event | None = None,
    inner_backend: httpcore.NetworkBackend | None = None,
    resolver: ResolverFn | None = None,
) -> ScopedHTTPTransport:
    """Create a public-API ScopedHTTPTransport disabling env proxies and keep-alive reuse."""
    return ScopedHTTPTransport(
        scope_manager,
        allow_internal=allow_internal,
        verify=verify,
        dns_timeout=dns_timeout,
        cancel_event=cancel_event,
        inner_backend=inner_backend,
        resolver=resolver,
    )
