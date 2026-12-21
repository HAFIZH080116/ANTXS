"""Safe, shell=False subprocess execution with isolation, timeouts, and cancellation."""

from __future__ import annotations

# ANTXS executes validated external security binaries via shell=False and isolated env.
import os
import shutil
import signal
import subprocess  # nosec B404
import tempfile
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from antxs.core.exceptions import ScanCancelledError, ToolExecutionError
from antxs.security.permissions import ensure_private_dir
from antxs.security.redaction import redact_text

MAX_OUTPUT_BYTES = 10 * 1024 * 1024  # 10 MiB safety cap per stream


@dataclass(frozen=True)
class SubprocessResult:
    """Captured output of a structured subprocess execution."""

    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    truncated: bool = False


def build_safe_env(temp_home: Path | None = None) -> dict[str, str]:
    """Construct minimal, controlled environment preventing home-dir pollution."""
    safe_path = os.environ.get(
        "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    )
    env: dict[str, str] = {
        "PATH": safe_path,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "NO_COLOR": "1",
        "TERM": "dumb",
        "DISABLE_TELEMETRY": "1",
        "DO_NOT_TRACK": "1",
        "CHECK_FOR_UPDATES": "false",
        "GITLEAKS_DISABLE_CHECK": "1",
    }
    if temp_home is not None:
        cfg_dir = ensure_private_dir(temp_home / ".config")
        cache_dir = ensure_private_dir(temp_home / ".cache")
        data_dir = ensure_private_dir(temp_home / ".local" / "share")
        env["HOME"] = str(temp_home)
        env["XDG_CONFIG_HOME"] = str(cfg_dir)
        env["XDG_CACHE_HOME"] = str(cache_dir)
        env["XDG_DATA_HOME"] = str(data_dir)
    else:
        for key in ("HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"):
            if key in os.environ:
                env[key] = os.environ[key]
    return env


def validate_command_args(args: Sequence[str]) -> list[str]:
    """Validate command list before calling subprocess (never allows shell strings)."""
    if isinstance(args, (str, bytes)):
        raise ToolExecutionError(
            "Perintah subprocess harus berupa daftar argumen, bukan string shell."
        )
    cleaned: list[str] = []
    for item in args:
        if not isinstance(item, str):
            raise ToolExecutionError(f"Argumen subprocess tidak valid: {item!r}")
        if "\x00" in item:
            raise ToolExecutionError("Argumen subprocess mengandung null byte.")
        cleaned.append(item)
    if not cleaned:
        raise ToolExecutionError("Daftar argumen subprocess kosong.")
    return cleaned


def _read_stream_capped(stream: object, cap: int, sink: list[bytes], flag: list[bool]) -> None:
    """Read subprocess pipe incrementally up to cap+1 bytes, draining remainder safely to avoid deadlock."""
    chunks: list[bytes] = []
    total = 0
    read_fn = getattr(stream, "read", None)
    if read_fn is None:
        return
    try:
        while True:
            chunk = read_fn(65536)
            if not chunk:
                break
            if total < cap:
                remaining = cap - total
                if len(chunk) > remaining:
                    chunks.append(chunk[:remaining])
                    total += remaining
                    flag[0] = True
                else:
                    chunks.append(chunk)
                    total += len(chunk)
            else:
                flag[0] = True
    except OSError:
        pass
    finally:
        sink.append(b"".join(chunks))


def run_safe_subprocess(
    args: Sequence[str],
    *,
    timeout: float = 60.0,
    cwd: Path | None = None,
    isolate_home: bool = True,
    cancel_event: threading.Event | None = None,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> SubprocessResult:
    """Execute an external command safely with shell=False, timeout, bounded output, and process-group cleanup."""
    if timeout <= 0:
        raise ToolExecutionError("Timeout subprocess harus lebih besar dari 0 detik.")
    if max_output_bytes <= 0:
        raise ToolExecutionError("Batas output subprocess harus lebih besar dari 0 byte.")

    cmd = validate_command_args(args)
    executable = cmd[0]
    if not os.path.isabs(executable):
        resolved = shutil.which(executable)
        if not resolved:
            raise ToolExecutionError(f"Binary tidak ditemukan di PATH: {executable}")
        cmd[0] = resolved

    if cwd is not None and not cwd.is_dir():
        raise ToolExecutionError(f"Direktori kerja tidak valid: {cwd}")

    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Pemindaian dibatalkan sebelum tool dijalankan.")

    temp_home_obj: tempfile.TemporaryDirectory[str] | None = None
    temp_home: Path | None = None
    if isolate_home:
        temp_home_obj = tempfile.TemporaryDirectory(prefix="antxs-tool-")
        temp_home = Path(temp_home_obj.name)
        ensure_private_dir(temp_home)

    start = time.monotonic()
    timed_out = False
    out_truncated = [False]
    err_truncated = [False]
    out_sink: list[bytes] = []
    err_sink: list[bytes] = []
    returncode = -1
    proc: subprocess.Popen[bytes] | None = None

    try:
        env = build_safe_env(temp_home=temp_home)
        # cmd is a validated list[str] with absolute binary path, shell=False, and isolated env.
        proc = subprocess.Popen(  # nosec B603
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd else None,
            env=env,
            start_new_session=True,
        )

        # Drain stdout/stderr incrementally in bounded threads to prevent deadlocks and OOM
        t_out = threading.Thread(
            target=_read_stream_capped,
            args=(proc.stdout, max_output_bytes, out_sink, out_truncated),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_read_stream_capped,
            args=(proc.stderr, max_output_bytes, err_sink, err_truncated),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        deadline = start + timeout
        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                _terminate_process_group(proc)
                raise ScanCancelledError("Pemindaian dibatalkan oleh pengguna.")
            if time.monotonic() >= deadline:
                timed_out = True
                _terminate_process_group(proc)
                break
            time.sleep(0.05)

        proc.wait(timeout=5)
        t_out.join(timeout=3)
        t_err.join(timeout=3)
        returncode = proc.returncode if proc.returncode is not None else -1
    except PermissionError as exc:
        raise ToolExecutionError(
            f"Izin tidak mencukupi untuk menjalankan {Path(cmd[0]).name}: {exc}"
        ) from exc
    except OSError as exc:
        raise ToolExecutionError(f"Gagal menjalankan {Path(cmd[0]).name}: {exc}") from exc
    except subprocess.TimeoutExpired:
        timed_out = True
        if proc is not None:
            _terminate_process_group(proc)
    finally:
        if proc is not None and proc.poll() is None:
            _terminate_process_group(proc)
        if temp_home_obj is not None:
            temp_home_obj.cleanup()

    stdout_bytes = out_sink[0] if out_sink else b""
    stderr_bytes = err_sink[0] if err_sink else b""
    duration = round(time.monotonic() - start, 3)
    return SubprocessResult(
        command=[redact_text(c, max_length=256) for c in cmd],
        returncode=returncode,
        stdout=stdout_bytes.decode("utf-8", errors="replace"),
        stderr=stderr_bytes.decode("utf-8", errors="replace"),
        duration_seconds=duration,
        timed_out=timed_out,
        truncated=out_truncated[0] or err_truncated[0],
    )


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Gracefully terminate a process group, escalating to SIGKILL if needed."""
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
