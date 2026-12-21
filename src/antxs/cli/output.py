"""Rich terminal UI helpers for clean, readable ANTXS output."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from antxs import __app_name__, __philosophy__, __tagline__, __version__
from antxs.core.models import (
    EnvironmentInfo,
    ScanRecord,
    Severity,
    ToolInfo,
    ToolStatus,
    UpdateItemStatus,
)

console = Console()
err_console = Console(stderr=True)

_SEV_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
    Severity.INFORMATIONAL: "dim white",
}

_STATUS_STYLE = {
    ToolStatus.AVAILABLE: "bold green",
    ToolStatus.BUILTIN: "bold cyan",
    ToolStatus.MISSING: "yellow",
    ToolStatus.RESTRICTED: "magenta",
    ToolStatus.WRONG_BINARY: "red",
    ToolStatus.EXCLUDED_POLICY: "dim yellow",
    ToolStatus.EXTENDED_STUB: "dim",
}


def print_banner() -> None:
    banner = Text()
    banner.append("   ___   _   _ _______  __ ____  \n", style="bold cyan")
    banner.append("  / _ \\ | \\ | |_   _\\ \\/ // ___| \n", style="bold cyan")
    banner.append(" | |_| ||  \\| | | |  \\  / \\___ \\ \n", style="bold blue")
    banner.append(" |_| |_||_|\\__| |_|  /_/\\_____/ \n", style="bold blue")
    banner.append(f"\n{__app_name__} v{__version__} — {__tagline__}\n", style="bold white")
    banner.append(f"{__philosophy__} | Local-First · Privacy-First", style="dim")
    console.print(Panel(banner, border_style="cyan", padding=(1, 2)))


def print_quick_start() -> None:
    table = Table(
        title="Perintah Utama (command -> subcommand -> option/flag -> argument)",
        border_style="dim",
    )
    table.add_column("Perintah", style="bold green", no_wrap=True)
    table.add_column("Fungsi Singkat")
    table.add_row("antxs doctor", "Cek Kali Linux, Python, venv, dan status alat keamanan.")
    table.add_row("antxs tools", "Tampilkan seluruh engine bawaan, adapter, dan statusnya.")
    table.add_row("antxs scan example.com", "Pemindaian cepat & aman (profil quick default).")
    table.add_row(
        "antxs scan ./proyek --profile standard", "Audit kode lokal, rahasia, & Dockerfile."
    )
    table.add_row("antxs report latest", "Ringkasan laporan pemindaian terbaru.")
    table.add_row(
        "antxs report export <id> --format pdf", "Ekspor laporan ke HTML, JSON, SARIF, atau PDF."
    )
    table.add_row(
        "antxs update check", "Cek versi aplikasi & alat (tanpa auto-update tersembunyi)."
    )
    table.add_row("antxs dashboard", "Buka dashboard web lokal di http://127.0.0.1:8765.")
    console.print(table)


def print_error(message: str, *, hint: str | None = None) -> None:
    err_console.print(f"[bold red]Kesalahan:[/bold red] {message}")
    if hint:
        err_console.print(f"[dim]Saran:[/dim] {hint}")


def print_environment(env: EnvironmentInfo) -> None:
    tbl = Table(title="Lingkungan Sistem", border_style="cyan")
    tbl.add_column("Komponen", style="bold")
    tbl.add_column("Nilai")
    tbl.add_row("OS", f"{env.os_name} ({env.os_codename})")
    tbl.add_row("Kali Linux", "Ya" if env.is_kali else "Tidak")
    tbl.add_row("Kernel / Arch", f"{env.kernel} / {env.architecture}")
    tbl.add_row("Python", f"{env.python_version} ({env.python_executable})")
    tbl.add_row("Virtualenv", "Aktif" if env.in_virtualenv else "Tidak (sistem)")
    tbl.add_row("SQLite", env.sqlite_version)
    tbl.add_row("Package Manager", ", ".join(env.package_managers) or "-")
    console.print(tbl)
    for note in env.notes:
        console.print(f"[dim]• {note}[/dim]")


def print_tools_table(tools: list[ToolInfo]) -> None:
    tbl = Table(title=f"Inventaris Alat & Engine ANTXS ({len(tools)} entri)", border_style="cyan")
    tbl.add_column("Nama", style="bold")
    tbl.add_column("Kategori")
    tbl.add_column("Status")
    tbl.add_column("Versi")
    tbl.add_column("Keterangan Singkat")
    for t in tools:
        style = _STATUS_STYLE.get(t.status, "")
        note = t.status_reason or t.description
        tbl.add_row(
            t.name,
            t.category.value,
            Text(t.status.value.upper(), style=style),
            t.version or "-",
            note[:72],
        )
    console.print(tbl)


def print_scan_summary(scan: ScanRecord) -> None:
    header = (
        f"[bold]Target:[/bold] {scan.normalized_target} ({scan.target_type.value})\n"
        f"[bold]Scan ID:[/bold] {scan.scan_id} | [bold]Profil:[/bold] {scan.profile.value.upper()} | "
        f"[bold]Status:[/bold] {scan.status.value.upper()} | [bold]Durasi:[/bold] {scan.duration_seconds:.2f}s"
    )
    console.print(Panel(header, title="Ringkasan Asesmen ANTXS", border_style="cyan"))

    sev_tbl = Table(show_header=True, border_style="dim")
    for s in Severity:
        sev_tbl.add_column(s.value, justify="center")
    sev_tbl.add_column("TOTAL", justify="center", style="bold")
    sev_tbl.add_row(
        *[str(scan.severity_counts.get(s.value, 0)) for s in Severity],
        str(scan.total_findings),
    )
    console.print(sev_tbl)

    if scan.findings:
        f_tbl = Table(title="Daftar Temuan (diurutkan berdasarkan skor risiko)", border_style="dim")
        f_tbl.add_column("ID", no_wrap=True)
        f_tbl.add_column("Severity", no_wrap=True)
        f_tbl.add_column("Risk", justify="right")
        f_tbl.add_column("Judul")
        f_tbl.add_column("Lokasi")
        f_tbl.add_column("Tool")
        for f in scan.findings[:25]:
            f_tbl.add_row(
                f.finding_id,
                Text(f.severity.value, style=_SEV_STYLE[f.severity]),
                f"{f.risk_score:.1f}",
                f.title[:52],
                f.location[:40],
                ", ".join(f.discovery_tools or [f.discovery_tool]),
            )
        console.print(f_tbl)
        if len(scan.findings) > 25:
            console.print(
                f"[dim]Menampilkan 25 dari {len(scan.findings)} temuan. Buka laporan lengkap untuk rincian.[/dim]"
            )
    else:
        console.print("[green]Tidak ada temuan keamanan tercatat pada pemindaian ini.[/green]")

    if scan.correlation_groups:
        console.print(
            f"\n[bold yellow]Grup Korelasi Risiko ({len(scan.correlation_groups)}):[/bold yellow]"
        )
        for grp in scan.correlation_groups[:5]:
            console.print(
                f"  • {grp.get('group_id')} [{grp.get('combined_risk')}] — "
                f"{grp.get('title')} ({grp.get('finding_count')} temuan)"
            )

    if scan.report_paths:
        console.print("\n[bold]Lokasi Laporan Lokal:[/bold]")
        for fmt, path in scan.report_paths.items():
            console.print(f"  • {fmt.upper()}: {path}")

    if scan.errors:
        console.print("\n[bold yellow]Catatan Error Parsial:[/bold yellow]")
        for e in scan.errors[:5]:
            console.print(f"  • {e}")


def print_updates_table(items: list[UpdateItemStatus]) -> None:
    tbl = Table(
        title="Inventaris Versi Lokal (Read-Only — Versi Terbaru Upstream Belum Diperiksa Online)",
        border_style="cyan",
    )
    tbl.add_column("Komponen", style="bold")
    tbl.add_column("Exec / Subcmd")
    tbl.add_column("Paket (Mgr)")
    tbl.add_column("Versi Binary")
    tbl.add_column("Versi Paket OS")
    tbl.add_column("Status")
    tbl.add_column("Rekomendasi Tindakan")
    for item in items:
        exec_disp = item.executable_name or "-"
        if item.subcommand:
            exec_disp = f"{exec_disp} {item.subcommand}"
        pkg_disp = (
            f"{item.package_manager}:{item.package_name}"
            if item.package_manager and item.package_name
            else (item.package_manager or "-")
        )
        if item.current_version and item.version_verified:
            bin_ver = item.current_version
        else:
            bin_ver = f"({item.version_status})"
        tbl.add_row(
            Text(item.component, style="bold"),
            Text(exec_disp),
            Text(pkg_disp),
            Text(bin_ver),
            Text(item.package_version or "-"),
            Text(item.status),
            Text(item.recommended_command or "Periksa sumber resmi secara manual."),
        )
    console.print(tbl)
