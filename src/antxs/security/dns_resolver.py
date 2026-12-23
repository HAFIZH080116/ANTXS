"""Bounded, cancellation-aware DNS resolution shared by ScopeManager and security engines.

Python stdlib ``socket.getaddrinfo()`` is blocking inside libc and cannot be forcibly
interrupted from another Python thread. To prevent scans from hanging and to prevent
unbounded resolver-thread accumulation, lookups run in daemon threads guarded by a
module-level ``BoundedSemaphore(MAX_CONCURRENT_DNS_LOOKUPS)``. A slot is released ONLY
when the worker thread actually exits (never when the caller times out).
"""

from __future__ import annotations

import socket
import threading
import time
import typing
from collections.abc import Callable

from antxs.core.exceptions import ScanCancelledError, ScopeError

DEFAULT_DNS_TIMEOUT = 5.0
MAX_CONCURRENT_DNS_LOOKUPS = 4

_DNS_SEMAPHORE = threading.BoundedSemaphore(MAX_CONCURRENT_DNS_LOOKUPS)

AddrInfoResult = list[tuple[typing.Any, typing.Any, typing.Any, typing.Any, tuple[typing.Any, ...]]]
ResolverFn = Callable[[str, int], AddrInfoResult]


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

    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Resolusi DNS dibatalkan oleh pengguna.")
    if error_box:
        err = error_box[0]
        raise ScopeError(f"Resolusi DNS gagal untuk {host}: {err}") from err
    if not result_box:
        raise ScopeError(f"Resolusi DNS tidak mengembalikan hasil untuk {host}.")
    return result_box[0]
