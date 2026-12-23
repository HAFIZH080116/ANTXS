"""Main Typer CLI application for ANTXS."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from antxs import __version__
from antxs.cli.help_formatter import ANTXSHelpGroup
from antxs.cli.output import (
    console,
    print_banner,
    print_environment,
    print_error,
    print_quick_start,
    print_scan_summary,
    print_tools_table,
    print_updates_table,
)
from antxs.core.engine import ANTXSEngine
from antxs.core.exceptions import ANTXSError
from antxs.core.models import (
    ScanConfig,
    ScanProfile,
    ScopeDefinition,
    ToolStatus,
    VerificationStatus,
)
from antxs.security.scope import ScopeManager, load_scope_file

app = typer.Typer(
    cls=ANTXSHelpGroup,
    name="antxs",
    help="ANTXS — Unified Cyber Security Assessment Platform (local-first & privacy-first).",
    no_args_is_help=False,
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)

tools_app = typer.Typer(rich_markup_mode=None, help="Kelola dan periksa inventaris alat keamanan.")
report_app = typer.Typer(rich_markup_mode=None, help="Lihat dan ekspor laporan asesmen lokal.")
history_app = typer.Typer(rich_markup_mode=None, help="Kelola riwayat pemindaian lokal.")
finding_app = typer.Typer(rich_markup_mode=None, help="Tinjau dan ubah status verifikasi temuan.")
update_app = typer.Typer(
    rich_markup_mode=None, help="Periksa status pembaruan tanpa auto-update tersembunyi."
)
config_app = typer.Typer(rich_markup_mode=None, help="Kelola konfigurasi YAML lokal ANTXS.")
scope_app = typer.Typer(
    rich_markup_mode=None, help="Validasi target dan file scope sebelum pemindaian."
)

app.add_typer(tools_app, name="tools")
app.add_typer(report_app, name="report")
app.add_typer(history_app, name="history")
app.add_typer(finding_app, name="finding")
app.add_typer(update_app, name="update")
app.add_typer(config_app, name="config")
app.add_typer(scope_app, name="scope")


def _engine(config_path: Path | None = None) -> ANTXSEngine:
    return ANTXSEngine(config_path=config_path)


@app.callback(invoke_without_command=True)
def root_callback(ctx: typer.Context) -> None:
    """Tampilkan sambutan dan panduan singkat jika dijalankan tanpa subcommand."""
    if ctx.invoked_subcommand is None:
        print_banner()
        print_quick_start()


@app.command("version")
def version_cmd() -> None:
    """Tampilkan versi ANTXS."""
    console.print(f"ANTXS v{__version__}")


@app.command("doctor")
def doctor_cmd(
    json_output: Annotated[
        bool, typer.Option("--json", help="Keluarkan hasil dalam format JSON.")
    ] = False,
) -> None:
    """Periksa lingkungan Kali Linux, Python, database lokal, dan ketersediaan alat."""
    engine = _engine()
    env, tool_list = engine.doctor()
    if json_output:
        payload = {
            "antxs_version": __version__,
            "environment": env.model_dump(mode="json"),
            "tool_summary": {
                s.value: sum(1 for t in tool_list if t.status == s) for s in ToolStatus
            },
            "tools": [t.model_dump(mode="json") for t in tool_list],
        }
        typer.echo(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    print_banner()
    print_environment(env)
    summary = {s.value: sum(1 for t in tool_list if t.status == s) for s in ToolStatus}
    console.print(
        f"\n[bold]Ringkasan Alat:[/bold] "
        f"[cyan]{summary['builtin']} bawaan[/cyan] | "
        f"[green]{summary['available']} siap[/green] | "
        f"[magenta]{summary['restricted']} dibatasi[/magenta] | "
        f"[yellow]{summary['missing']} belum terpasang[/yellow] | "
        f"[dim]{summary['excluded_policy']} dikecualikan kebijakan[/dim]"
    )
    console.print(f"[dim]Database lokal: {engine.config_manager.db_path}[/dim]")
    console.print(f"[dim]Direktori laporan: {engine.config_manager.report_dir}[/dim]")


@tools_app.callback(invoke_without_command=True)
def tools_list_cmd(
    ctx: typer.Context,
    only_ready: Annotated[
        bool, typer.Option("--ready", help="Tampilkan hanya alat bawaan & siap pakai.")
    ] = False,
    json_output: Annotated[bool, typer.Option("--json", help="Output JSON.")] = False,
) -> None:
    """Daftar seluruh engine bawaan, adapter eksternal, dan modul ekstensi."""
    if ctx.invoked_subcommand is not None:
        return
    engine = _engine()
    all_tools = engine.list_tools(include_stubs=not only_ready)
    if only_ready:
        all_tools = [t for t in all_tools if t.status in {ToolStatus.BUILTIN, ToolStatus.AVAILABLE}]
    if json_output:
        typer.echo(
            json.dumps([t.model_dump(mode="json") for t in all_tools], indent=2, ensure_ascii=False)
        )
        return
    print_tools_table(all_tools)


@tools_app.command("info")
def tools_info_cmd(
    name: Annotated[str, typer.Argument(help="Nama alat atau engine ANTXS.")],
) -> None:
    """Tampilkan detail lengkap satu alat."""
    engine = _engine()
    info = engine.registry.get_tool_info(name)
    if not info:
        print_error(
            f"Alat tidak ditemukan di registry: {name}",
            hint="Jalankan `antxs tools` untuk daftar lengkap.",
        )
        raise typer.Exit(code=1)
    tbl = Table(title=f"Detail Alat: {info.display_name}", border_style="cyan")
    tbl.add_column("Atribut", style="bold")
    tbl.add_column("Nilai")
    tbl.add_row("ID", info.name)
    tbl.add_row("Kategori", info.category.value)
    tbl.add_row("Status", info.status.value.upper())
    tbl.add_row("Binary / Path", info.binary_path or info.binary or "-")
    tbl.add_row("Versi", info.version or "-")
    tbl.add_row("Lisensi", info.license_name or "-")
    tbl.add_row("Sumber Resmi", info.official_source or "-")
    tbl.add_row("Deskripsi", info.description)
    if info.status_reason:
        tbl.add_row("Catatan Status", info.status_reason)
    if info.install_hint:
        tbl.add_row("Petunjuk Instalasi", info.install_hint)
    console.print(tbl)


@app.command("scan")
def scan_cmd(
    target: Annotated[
        str,
        typer.Argument(help="Target: domain, URL, IP, CIDR, file OpenAPI, atau path proyek lokal."),
    ],
    profile: Annotated[
        ScanProfile,
        typer.Option("--profile", "-p", help="Profil: quick, standard, advanced, atau deep."),
    ] = ScanProfile.QUICK,
    scope_file: Annotated[
        Path | None, typer.Option("--scope-file", help="Path ke file scope YAML/JSON/TXT.")
    ] = None,
    authorize: Annotated[
        bool,
        typer.Option(
            "--authorize", help="Konfirmasi otorisasi eksplisit (wajib untuk advanced/deep scan)."
        ),
    ] = False,
    auth_ref: Annotated[
        str | None, typer.Option("--auth-ref", help="Referensi tiket/dokumen otorisasi.")
    ] = None,
    formats: Annotated[
        str,
        typer.Option("--format", "-f", help="Format laporan (pisah koma): html,json,sarif,pdf."),
    ] = "html,json",
    tools: Annotated[
        str | None, typer.Option("--tools", help="Batasi ke tool tertentu (pisah koma).")
    ] = None,
    timeout: Annotated[
        int, typer.Option("--timeout", help="Batas waktu total pemindaian (detik).")
    ] = 120,
    per_tool_timeout: Annotated[
        int, typer.Option("--tool-timeout", help="Batas waktu per alat (detik).")
    ] = 60,
    rate_limit: Annotated[
        float, typer.Option("--rate-limit", help="Batas permintaan per detik.")
    ] = 2.0,
    allow_internal: Annotated[
        bool,
        typer.Option("--allow-internal", help="Izinkan target lokal/internal yang diotorisasi."),
    ] = False,
    offline: Annotated[
        bool, typer.Option("--offline", help="Mode offline (tanpa koneksi jaringan keluar).")
    ] = False,
    no_report: Annotated[
        bool, typer.Option("--no-report", help="Jangan buat file laporan otomatis.")
    ] = False,
    json_output: Annotated[
        bool, typer.Option("--json", help="Cetak hasil ringkas dalam format JSON.")
    ] = False,
) -> None:
    """Jalankan asesmen keamanan defensif pada target yang diotorisasi."""
    engine = _engine()
    try:
        scope_def = load_scope_file(scope_file) if scope_file else ScopeDefinition()
        fmt_list = [f.strip().lower() for f in formats.split(",") if f.strip()]
        tool_list = [t.strip() for t in tools.split(",") if t.strip()] if tools else None
        cfg = ScanConfig(
            target=target,
            profile=profile,
            scope=scope_def,
            enabled_tools=tool_list,
            timeout_seconds=timeout,
            per_tool_timeout=per_tool_timeout,
            rate_limit_rps=rate_limit,
            allow_internal=allow_internal,
            offline=offline,
            authorize_deep=authorize,
            authorization_reference=auth_ref,
            report_formats=fmt_list,
            generate_reports=not no_report,
        )

        if json_output:
            record = engine.scan(cfg)
            typer.echo(json.dumps(record.model_dump(mode="json"), indent=2, ensure_ascii=False))
            return

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=True,
        ) as progress:
            task = progress.add_task("Menyiapkan asesmen ANTXS...", total=None)

            def on_progress(stage: str, detail: str) -> None:
                progress.update(task, description=f"[bold cyan]{stage}[/bold cyan] — {detail}")

            record = engine.scan(cfg, on_progress=on_progress)

        print_scan_summary(record)
    except ANTXSError as exc:
        print_error(exc.message, hint=exc.hint)
        raise typer.Exit(code=exc.exit_code) from exc


@report_app.command("latest")
def report_latest_cmd(
    json_output: Annotated[bool, typer.Option("--json", help="Output JSON.")] = False,
) -> None:
    """Tampilkan ringkasan laporan pemindaian terbaru."""
    engine = _engine()
    scan = engine.db.get_latest_scan(include_findings=True)
    if not scan:
        print_error(
            "Belum ada riwayat pemindaian lokal.",
            hint="Jalankan `antxs scan <target>` terlebih dahulu.",
        )
        raise typer.Exit(code=1)
    if json_output:
        typer.echo(json.dumps(scan.model_dump(mode="json"), indent=2, ensure_ascii=False))
        return
    print_scan_summary(scan)


@report_app.command("show")
def report_show_cmd(
    scan_id: Annotated[str, typer.Argument(help="ID pemindaian (atau 'latest').")],
) -> None:
    """Tampilkan detail laporan berdasarkan Scan ID."""
    engine = _engine()
    scan = (
        engine.db.get_latest_scan(include_findings=True)
        if scan_id == "latest"
        else engine.db.get_scan(scan_id, include_findings=True)
    )
    if not scan:
        print_error(f"Scan ID tidak ditemukan: {scan_id}")
        raise typer.Exit(code=1)
    print_scan_summary(scan)


@report_app.command("export")
def report_export_cmd(
    scan_id: Annotated[str, typer.Argument(help="Scan ID atau 'latest'.")],
    fmt: Annotated[
        str, typer.Option("--format", "-f", help="Format: html, json, sarif, atau pdf.")
    ] = "html",
) -> None:
    """Ekspor ulang laporan pemindaian lokal ke format tertentu."""
    engine = _engine()
    scan = (
        engine.db.get_latest_scan(include_findings=True)
        if scan_id == "latest"
        else engine.db.get_scan(scan_id, include_findings=True)
    )
    if not scan:
        print_error(f"Scan ID tidak ditemukan: {scan_id}")
        raise typer.Exit(code=1)
    try:
        generated = engine.reporter.generate(scan, formats=[f.strip() for f in fmt.split(",")])
        merged_paths = dict(scan.report_paths)
        merged_paths.update(generated)
        engine.db.update_report_paths(scan.scan_id, merged_paths)
        for key, path in generated.items():
            console.print(f"[green]Laporan {key.upper()} dibuat:[/green] {path}")
    except ANTXSError as exc:
        print_error(exc.message, hint=exc.hint)
        raise typer.Exit(code=exc.exit_code) from exc


@history_app.callback(invoke_without_command=True)
def history_list_cmd(
    ctx: typer.Context,
    limit: Annotated[int, typer.Option("--limit", "-n", help="Jumlah entri maksimal.")] = 20,
) -> None:
    """Tampilkan riwayat pemindaian lokal."""
    if ctx.invoked_subcommand is not None:
        return
    engine = _engine()
    scans = engine.db.list_scans(limit=limit)
    if not scans:
        console.print("[dim]Belum ada riwayat pemindaian tersimpan.[/dim]")
        return
    tbl = Table(title="Riwayat Pemindaian Lokal ANTXS", border_style="cyan")
    tbl.add_column("Scan ID", no_wrap=True)
    tbl.add_column("Target")
    tbl.add_column("Profil")
    tbl.add_column("Status")
    tbl.add_column("Temuan", justify="right")
    tbl.add_column("Waktu (UTC)")
    for s in scans:
        tbl.add_row(
            s.scan_id,
            s.normalized_target[:40],
            s.profile.value,
            s.status.value,
            str(s.total_findings),
            s.started_at.strftime("%Y-%m-%d %H:%M"),
        )
    console.print(tbl)


@history_app.command("delete")
def history_delete_cmd(
    scan_id: Annotated[str, typer.Argument(help="Scan ID yang akan dihapus.")],
    confirm: Annotated[
        bool, typer.Option("--confirm", help="Konfirmasi penghapusan permanen lokal.")
    ] = False,
) -> None:
    """Hapus satu catatan pemindaian lokal secara eksplisit."""
    if not confirm:
        print_error(
            "Penghapusan memerlukan flag --confirm.",
            hint=f"Jalankan: antxs history delete {scan_id} --confirm",
        )
        raise typer.Exit(code=1)
    engine = _engine()
    if engine.db.delete_scan(scan_id):
        console.print(f"[green]Riwayat pemindaian {scan_id} telah dihapus.[/green]")
    else:
        print_error(f"Scan ID tidak ditemukan: {scan_id}")
        raise typer.Exit(code=1)


@finding_app.command("show")
def finding_show_cmd(
    finding_id: Annotated[str, typer.Argument(help="ID temuan (mis. ANTXS-...).")],
) -> None:
    """Tampilkan detail lengkap satu temuan keamanan."""
    engine = _engine()
    f = engine.db.get_finding(finding_id)
    if not f:
        print_error(f"Temuan tidak ditemukan: {finding_id}")
        raise typer.Exit(code=1)
    console.print(f"[bold cyan]{f.finding_id}[/bold cyan] — [bold]{f.title}[/bold]")
    console.print(
        f"Severity: {f.severity.value} | Confidence: {f.confidence.value} | Risk: {f.risk_score}/10 | "
        f"Status: {f.verification_status.value} | Kategori: {f.category}"
    )
    console.print(
        f"Lokasi: {f.location} | Metode: {f.detection_method} | Tool: {', '.join(f.discovery_tools or [f.discovery_tool])}"
    )
    if f.context:
        console.print(f"Konteks: {f.context}")
    if f.correlation_group_id:
        console.print(
            f"[bold yellow]Korelasi ({f.correlation_group_id}):[/bold yellow] {f.correlation_note or '-'}"
        )
    console.print(f"\n[bold]Deskripsi:[/bold] {f.description}")
    console.print(f"[bold]Dampak:[/bold] {f.impact}")
    console.print(f"[bold]Remediasi:[/bold] {f.remediation}")
    if f.cwe_ids or f.cve_ids:
        console.print(f"[bold]Referensi CVE/CWE:[/bold] {', '.join(f.cve_ids + f.cwe_ids)}")
    if f.owasp_top10:
        console.print(f"[bold]OWASP Top 10:2025:[/bold] {', '.join(f.owasp_top10)}")
    if f.evidence:
        console.print(f"\n[bold]Bukti (teredaksi):[/bold]\n{f.evidence}")
    if f.review_note:
        console.print(f"\n[bold]Catatan Review:[/bold] {f.review_note}")


@finding_app.command("review")
def finding_review_cmd(
    finding_id: Annotated[str, typer.Argument(help="ID temuan.")],
    status: Annotated[
        VerificationStatus, typer.Option("--status", "-s", help="Status verifikasi baru.")
    ],
    note: Annotated[
        str | None, typer.Option("--note", "-n", help="Catatan review opsional.")
    ] = None,
) -> None:
    """Perbarui status verifikasi/remediasi temuan secara lokal."""
    engine = _engine()
    if engine.db.update_finding_review(finding_id, status, note):
        console.print(f"[green]Status {finding_id} diperbarui menjadi {status.value}.[/green]")
    else:
        print_error(f"Temuan tidak ditemukan: {finding_id}")
        raise typer.Exit(code=1)


@update_app.command("check")
def update_check_cmd(
    json_output: Annotated[bool, typer.Option("--json", help="Output JSON.")] = False,
) -> None:
    """Inventarisasi versi lokal komponen, template, dan alat eksternal (offline, read-only)."""
    engine = _engine()
    items = engine.check_updates(offline=True)
    if json_output:
        payload = {
            "check_mode": "local_inventory",
            "online_check_performed": False,
            "note": (
                "Pemeriksaan ini hanya membaca inventaris lokal secara offline. "
                "Tidak ada komponen yang dinyatakan up-to-date terhadap versi terbaru upstream."
            ),
            "items": [i.model_dump(mode="json") for i in items],
        }
        typer.echo(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    console.print(
        "[bold cyan]Mode:[/bold cyan] Inventaris Lokal (offline) — versi terbaru upstream "
        "[bold]belum diperiksa secara online[/bold]."
    )
    print_updates_table(items)
    console.print(
        "[dim]ANTXS tidak pernah menjalankan pembaruan sistem, pemeriksaan online tersembunyi, atau upload data.[/dim]"
    )


@update_app.command("history")
def update_history_cmd() -> None:
    """Tampilkan riwayat pemeriksaan pembaruan lokal."""
    engine = _engine()
    entries = engine.updater.get_history()
    if not entries:
        console.print("[dim]Belum ada riwayat pemeriksaan pembaruan.[/dim]")
        return
    tbl = Table(title="Riwayat Pembaruan Lokal", border_style="cyan")
    tbl.add_column("Waktu (UTC)")
    tbl.add_column("Aksi")
    tbl.add_column("Komponen")
    tbl.add_column("Status")
    tbl.add_column("Detail")
    for e in entries:
        tbl.add_row(
            e.timestamp.strftime("%Y-%m-%d %H:%M"),
            e.action,
            e.component,
            e.status,
            e.details or "-",
        )
    console.print(tbl)


@config_app.command("init")
def config_init_cmd() -> None:
    """Buat file konfigurasi YAML default lokal dengan izin aman (0600)."""
    engine = _engine()
    path = engine.config_manager.save()
    console.print(f"[green]Konfigurasi default disimpan:[/green] {path}")


@config_app.command("show")
def config_show_cmd() -> None:
    """Tampilkan konfigurasi lokal aktif saat ini."""
    engine = _engine()
    console.print(f"[dim]Path: {engine.config_manager.config_path}[/dim]")
    typer.echo(json.dumps(engine.config.model_dump(mode="json"), indent=2, ensure_ascii=False))


@scope_app.command("validate")
def scope_validate_cmd(
    target: Annotated[str, typer.Argument(help="Target yang akan divalidasi.")],
    scope_file: Annotated[
        Path | None, typer.Option("--scope-file", help="File scope YAML/JSON/TXT.")
    ] = None,
    allow_internal: Annotated[
        bool, typer.Option("--allow-internal", help="Izinkan alamat internal/lokal.")
    ] = False,
) -> None:
    """Validasi apakah target valid dan sesuai kebijakan scope ANTXS."""
    try:
        scope_def = load_scope_file(scope_file) if scope_file else ScopeDefinition()
        resolved = ScopeManager(scope_def).validate_target(target, allow_internal=allow_internal)
        console.print(
            f"[green]Target VALID & DALAM SCOPE:[/green] {resolved.normalized} ({resolved.target_type.value})"
        )
    except ANTXSError as exc:
        print_error(exc.message, hint=exc.hint)
        raise typer.Exit(code=exc.exit_code) from exc


@app.command("dashboard")
def dashboard_cmd(
    host: Annotated[
        str, typer.Option("--host", help="Host lokal (dibatasi ke loopback 127.0.0.1/localhost).")
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Port lokal dashboard.")] = 8765,
) -> None:
    """Jalankan dashboard web lokal-only untuk melihat hasil dan mengelola remediasi."""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        print_error(
            f"Host non-loopback ditolak demi keamanan local-first: {host}",
            hint="Gunakan 127.0.0.1 (default) agar dashboard hanya dapat diakses dari mesin lokal.",
        )
        raise typer.Exit(code=2)
    try:
        import uvicorn

        from antxs.dashboard.server import create_dashboard_app
    except ImportError as exc:
        print_error(
            "Dependensi dashboard (fastapi/uvicorn/jinja2) belum terpasang.",
            hint="Pasang dengan `pip install 'antxs[dashboard]'` di dalam virtual environment.",
        )
        raise typer.Exit(code=1) from exc

    import secrets

    engine = _engine()
    session_token = secrets.token_urlsafe(32)
    fastapi_app = create_dashboard_app(engine, auth_token=session_token)
    console.print(
        f"[bold cyan]ANTXS Dashboard lokal aktif di:[/bold cyan] http://{host}:{port}/#token={session_token}"
    )
    console.print(
        "[dim]Token sesi sementara hanya disimpan di memori (tidak dicatat ke log atau disk). "
        "Hanya terikat ke loopback lokal. Tekan Ctrl+C untuk berhenti.[/dim]"
    )
    uvicorn.run(fastapi_app, host=host, port=port, log_level="warning")


def main() -> int:
    try:
        app()
        return 0
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return code
    except KeyboardInterrupt:
        console.print("\n[yellow]Dibatalkan oleh pengguna.[/yellow]")
        return 130
    except ANTXSError as exc:
        print_error(exc.message, hint=exc.hint)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
