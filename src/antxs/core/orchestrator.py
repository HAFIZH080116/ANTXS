"""ScanOrchestrator coordinating scope enforcement, engines, adapters, normalization, and reporting."""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime

from antxs import __version__
from antxs.adapters.manager import ToolAdapterManager
from antxs.adapters.registry import ToolRegistry
from antxs.core.exceptions import AuthorizationRequiredError, ScanCancelledError, ScopeError
from antxs.core.models import (
    Finding,
    ScanConfig,
    ScanProfile,
    ScanRecord,
    ScanStatus,
    Severity,
    TargetType,
    ToolExecutionResult,
)
from antxs.database.manager import DatabaseManager
from antxs.engines.access_control_engine import AccessControlEngine
from antxs.engines.api_engine import run_api_schema_scan
from antxs.engines.auth_engine import AuthSecurityEngine
from antxs.engines.base_engine import DetectionEngine, EngineContext
from antxs.engines.code_engine import run_local_code_scan
from antxs.engines.cookie_engine import CookieSecurityEngine
from antxs.engines.dns_engine import run_dns_hygiene
from antxs.engines.injection_engine import InjectionDetectionEngine
from antxs.engines.request_security_engine import RequestSecurityEngine
from antxs.engines.session_engine import SessionSecurityEngine
from antxs.engines.ssrf_engine import SsrfDetectionEngine
from antxs.engines.tls_engine import run_tls_inspection
from antxs.engines.web_passive import fetch_http_snapshot, run_web_passive_scan
from antxs.engines.xss_engine import XssDetectionEngine
from antxs.findings.correlation import correlate_findings
from antxs.findings.deduplicator import deduplicate_findings
from antxs.findings.risk import prioritize_findings
from antxs.reporting.generator import ReportGenerator
from antxs.security.scope import ScopeManager

ProgressCallback = Callable[[str, str], None]

_logger = logging.getLogger("antxs.orchestrator")


def _generate_scan_id() -> str:
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return f"scan-{stamp}-{uuid.uuid4().hex[:6]}"


def _assign_scan_finding_ids(findings: list[Finding], scan_id: str) -> None:
    """Assign scan-unique finding IDs while keeping deterministic fingerprints intact."""
    scan_suffix = scan_id[-6:].upper()
    for idx, finding in enumerate(findings, start=1):
        finding.scan_id = scan_id
        if finding.fingerprint:
            finding.finding_id = f"ANTXS-{finding.fingerprint[:10].upper()}-{scan_suffix}"
        else:
            finding.finding_id = f"ANTXS-{idx:04d}-{scan_suffix}"


class ScanOrchestrator:
    """Executes structured, scope-locked, defensive security assessments."""

    def __init__(
        self,
        *,
        registry: ToolRegistry,
        db: DatabaseManager,
        reporter: ReportGenerator,
        disabled_tools: list[str] | None = None,
    ) -> None:
        self.registry = registry
        self.db = db
        self.reporter = reporter
        self.adapter_manager = ToolAdapterManager(registry, disabled_tools=disabled_tools)

    def run_scan(
        self,
        config: ScanConfig,
        *,
        on_progress: ProgressCallback | None = None,
        cancel_event: threading.Event | None = None,
    ) -> ScanRecord:
        """Run a full assessment pipeline and persist record + reports locally."""
        start_wall = datetime.now(UTC)
        start_mono = time.monotonic()
        deadline_mono = start_mono + float(config.timeout_seconds)
        deadline_exceeded = False
        scan_id = _generate_scan_id()

        def emit(stage: str, detail: str) -> None:
            if on_progress:
                on_progress(stage, detail)

        # 1. Advanced / Deep scan authorization gate
        if config.profile in {ScanProfile.ADVANCED, ScanProfile.DEEP} and not (
            config.authorize_deep or config.scope.authorization_granted
        ):
            raise AuthorizationRequiredError(
                f"Profil {config.profile.value.upper()} SCAN memerlukan otorisasi eksplisit sebelum dijalankan.",
                hint="Tambahkan flag `--authorize` (dan `--auth-ref <nomor-tiket>`) hanya untuk lingkungan yang Anda miliki atau diizinkan secara resmi.",
            )

        # 2. Scope & target validation (subject to global deadline and cancellation)
        all_findings: list[Finding] = []
        tools_executed: list[dict[str, object]] = []
        tools_skipped: list[dict[str, str]] = []
        limitations: list[str] = []
        errors: list[str] = []
        any_tool_failed = False

        def _mark_deadline_exceeded() -> None:
            nonlocal deadline_exceeded
            deadline_exceeded = True
            msg = (
                f"Batas waktu total pemindaian ({config.timeout_seconds}s) "
                "tercapai; tahap berikutnya dihentikan."
            )
            if msg not in limitations:
                limitations.append(msg)

        def remaining_time() -> float:
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelledError("Pemindaian dibatalkan oleh pengguna.")
            return deadline_mono - time.monotonic()

        def check_deadline() -> bool:
            if remaining_time() <= 0:
                _mark_deadline_exceeded()
                return True
            return False

        def bounded_timeout(cap: float | None = None) -> float | None:
            rem = remaining_time()
            if rem <= 0:
                _mark_deadline_exceeded()
                return None
            limit = float(config.per_tool_timeout)
            if cap is not None:
                limit = min(limit, float(cap))
            return min(limit, rem)

        def _persist_early_record(
            early_status: ScanStatus,
            *,
            early_limitations: list[str],
            early_errors: list[str],
        ) -> ScanRecord:
            finished_wall = datetime.now(UTC)
            duration = round(time.monotonic() - start_mono, 3)
            early_rec = ScanRecord(
                scan_id=scan_id,
                target=config.target,
                normalized_target=config.target,
                target_type=TargetType.DOMAIN,
                profile=config.profile,
                status=early_status,
                started_at=start_wall,
                finished_at=finished_wall,
                duration_seconds=duration,
                antxs_version=__version__,
                scope_summary={},
                authorization_recorded=config.authorize_deep or config.scope.authorization_granted,
                authorization_reference=(
                    config.authorization_reference or config.scope.authorization_reference
                ),
                severity_counts={s.value: 0 for s in Severity},
                limitations=list(dict.fromkeys(early_limitations)),
                errors=early_errors,
            )
            self.db.save_scan(early_rec)
            return early_rec

        emit("Validasi Scope", f"Memvalidasi target: {config.target}")
        scope_mgr = ScopeManager(config.scope)
        allow_internal = config.allow_internal or config.scope.allow_internal
        try:
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelledError("Pemindaian dibatalkan sebelum validasi target.")
            if check_deadline():
                limitations.append(
                    "Pemindaian otomatis tidak menjamin seluruh kerentanan terdeteksi; verifikasi manual tetap dianjurkan."
                )
                return _persist_early_record(
                    ScanStatus.PARTIAL,
                    early_limitations=limitations,
                    early_errors=[],
                )
            target = scope_mgr.validate_target(
                config.target,
                allow_internal=allow_internal,
                resolve_dns=not config.offline and config.target not in {"localhost", "127.0.0.1"},
                deadline=deadline_mono,
                cancel_event=cancel_event,
            )
        except (ScanCancelledError, KeyboardInterrupt):
            limitations.append("Pemindaian dihentikan/dibatalkan pada tahap validasi target.")
            limitations.append(
                "Pemindaian otomatis tidak menjamin seluruh kerentanan terdeteksi; verifikasi manual tetap dianjurkan."
            )
            return _persist_early_record(
                ScanStatus.CANCELLED,
                early_limitations=limitations,
                early_errors=[],
            )
        except ScopeError as exc:
            if (deadline_mono - time.monotonic()) <= 0 or "timeout" in exc.message.lower():
                _mark_deadline_exceeded()
                errors.append(f"[scope] {exc.message}")
                limitations.append(
                    "Pemindaian otomatis tidak menjamin seluruh kerentanan terdeteksi; verifikasi manual tetap dianjurkan."
                )
                return _persist_early_record(
                    ScanStatus.PARTIAL,
                    early_limitations=limitations,
                    early_errors=errors,
                )
            raise

        locked_scope = scope_mgr.derive_base_scope(target)
        locked_scope.allow_internal = allow_internal
        locked_scope.authorization_granted = (
            config.authorize_deep or config.scope.authorization_granted
        )
        locked_scope.authorization_reference = (
            config.authorization_reference or config.scope.authorization_reference
        )
        locked_mgr = ScopeManager(locked_scope)
        limitations.extend(target.warnings)

        def record_result(res: ToolExecutionResult) -> None:
            nonlocal any_tool_failed
            if res.skipped:
                tools_skipped.append(
                    {
                        "tool": res.tool_name,
                        "reason": "; ".join(res.warnings) or "Dilewati.",
                    }
                )
                return
            tools_executed.append(
                {
                    "tool": res.tool_name,
                    "version": res.tool_version,
                    "status": "ok" if res.success else "error",
                    "duration": res.duration_seconds,
                    "findings_count": len(res.findings),
                }
            )
            all_findings.extend(res.findings)
            if res.warnings:
                limitations.extend(f"[{res.tool_name}] {w}" for w in res.warnings)
            if not res.success and res.error_message:
                any_tool_failed = True
                errors.append(f"[{res.tool_name}] {res.error_message}")

        status = ScanStatus.RUNNING
        requested_set = (
            {t.strip().lower() for t in config.enabled_tools} if config.enabled_tools else None
        )
        web_engines: tuple[DetectionEngine, ...] = (
            CookieSecurityEngine(),
            SessionSecurityEngine(),
            AuthSecurityEngine(),
            RequestSecurityEngine(),
            XssDetectionEngine(),
            InjectionDetectionEngine(),
        )
        local_engines: tuple[DetectionEngine, ...] = (
            XssDetectionEngine(),
            InjectionDetectionEngine(),
            SessionSecurityEngine(),
            AuthSecurityEngine(),
            AccessControlEngine(),
            RequestSecurityEngine(),
            SsrfDetectionEngine(),
        )
        correlation_groups: list[dict[str, object]] = []

        def wants(engine_name: str) -> bool:
            return requested_set is None or engine_name in requested_set

        try:
            # 3. Built-in pure-Python defensive engines
            if target.target_type in {TargetType.DOMAIN, TargetType.URL}:
                if wants("antxs-dns") and not check_deadline():
                    dns_to = bounded_timeout(12.0)
                    if dns_to is not None:
                        emit("Engine Bawaan", "Memeriksa postur DNS (SPF, DMARC, CAA)...")
                        record_result(
                            run_dns_hygiene(
                                target,
                                offline=config.offline,
                                timeout=dns_to,
                                scope_manager=locked_mgr,
                                allow_internal=allow_internal,
                                cancel_event=cancel_event,
                                deadline=deadline_mono,
                            )
                        )
                        check_deadline()

                if (
                    not deadline_exceeded
                    and not config.offline
                    and wants("antxs-tls")
                    and not check_deadline()
                ):
                    tls_to = bounded_timeout(15.0)
                    if tls_to is not None:
                        emit("Engine Bawaan", "Memeriksa protokol TLS & sertifikat X.509...")
                        record_result(
                            run_tls_inspection(
                                target,
                                timeout=tls_to,
                                scope_manager=locked_mgr,
                                allow_internal=allow_internal,
                                cancel_event=cancel_event,
                                deadline=deadline_mono,
                            )
                        )
                        check_deadline()
                elif config.offline and wants("antxs-tls"):
                    tools_skipped.append({"tool": "antxs-tls", "reason": "Mode offline aktif."})

                need_http = wants("antxs-web-passive") or any(wants(e.name) for e in web_engines)
                http_snapshot = None
                snap_err: str | None = None
                if (
                    not deadline_exceeded
                    and not config.offline
                    and need_http
                    and not check_deadline()
                ):
                    http_to = bounded_timeout(20.0)
                    if http_to is not None:
                        emit("Engine Bawaan", "Mengambil snapshot HTTP pasif (sekali akses)...")
                        http_snapshot, snap_warnings, snap_err = fetch_http_snapshot(
                            target,
                            locked_mgr,
                            timeout=http_to,
                            rate_limit_rps=config.rate_limit_rps,
                            allow_internal=allow_internal,
                            cancel_event=cancel_event,
                            deadline=deadline_mono,
                        )
                        if snap_warnings:
                            limitations.extend(f"[antxs-web-passive] {w}" for w in snap_warnings)
                        check_deadline()

                if (
                    not deadline_exceeded
                    and not config.offline
                    and wants("antxs-web-passive")
                    and not check_deadline()
                ):
                    emit("Engine Bawaan", "Inspeksi pasif HTTP (headers, cookies, CORS)...")
                    if http_snapshot is None:
                        record_result(
                            ToolExecutionResult(
                                tool_name="antxs-web-passive",
                                tool_version="builtin-1.1",
                                success=False,
                                error_message=snap_err or "Tidak ada respons HTTP.",
                            )
                        )
                    else:
                        wp_to = bounded_timeout(20.0)
                        if wp_to is not None:
                            record_result(
                                run_web_passive_scan(
                                    target,
                                    locked_mgr,
                                    profile=config.profile,
                                    timeout=wp_to,
                                    rate_limit_rps=config.rate_limit_rps,
                                    allow_internal=allow_internal,
                                    cancel_event=cancel_event,
                                    deadline=deadline_mono,
                                    http_snapshot=http_snapshot,
                                )
                            )
                            check_deadline()
                elif config.offline and wants("antxs-web-passive"):
                    tools_skipped.append(
                        {"tool": "antxs-web-passive", "reason": "Mode offline aktif."}
                    )

                if not config.offline and not deadline_exceeded:
                    for eng in web_engines:
                        if not wants(eng.name):
                            continue
                        eng_to = bounded_timeout(20.0)
                        if eng_to is None:
                            break
                        eng_ctx = EngineContext(
                            target=target,
                            scope_manager=locked_mgr,
                            profile=config.profile,
                            timeout=eng_to,
                            rate_limit_rps=config.rate_limit_rps,
                            allow_internal=allow_internal,
                            offline=config.offline,
                            authorize_active=locked_scope.authorization_granted,
                            cancel_event=cancel_event,
                            deadline=deadline_mono,
                            http_snapshot=http_snapshot,
                        )
                        emit("Engine Lanjutan", f"Menjalankan {eng.name}...")
                        record_result(eng.run(eng_ctx))
                        if check_deadline():
                            break
                elif config.offline:
                    for eng in web_engines:
                        if wants(eng.name):
                            tools_skipped.append(
                                {"tool": eng.name, "reason": "Mode offline aktif."}
                            )

            elif target.target_type == TargetType.API_SCHEMA:
                if wants("antxs-api-engine") and not check_deadline():
                    emit("Engine Bawaan", "Menganalisis keamanan skema OpenAPI/Swagger...")
                    record_result(
                        run_api_schema_scan(
                            target,
                            cancel_event=cancel_event,
                            deadline=deadline_mono,
                        )
                    )
                    check_deadline()

            elif target.target_type == TargetType.LOCAL_PATH:
                if wants("antxs-code-engine") and not check_deadline():
                    emit("Engine Bawaan", "Memindai kode lokal, pola rahasia, dan Dockerfile...")
                    record_result(
                        run_local_code_scan(
                            target,
                            cancel_event=cancel_event,
                            deadline=deadline_mono,
                        )
                    )
                    check_deadline()
                if not deadline_exceeded:
                    for eng in local_engines:
                        if not wants(eng.name):
                            continue
                        eng_to = bounded_timeout(20.0)
                        if eng_to is None:
                            break
                        local_ctx = EngineContext(
                            target=target,
                            scope_manager=locked_mgr,
                            profile=config.profile,
                            timeout=eng_to,
                            rate_limit_rps=config.rate_limit_rps,
                            allow_internal=allow_internal,
                            offline=config.offline,
                            authorize_active=locked_scope.authorization_granted,
                            cancel_event=cancel_event,
                            deadline=deadline_mono,
                        )
                        emit("Engine Lanjutan", f"Menjalankan {eng.name}...")
                        record_result(eng.run(local_ctx))
                        if check_deadline():
                            break

            # 4. External modular Kali/Linux tool adapters (safe selection)
            if not deadline_exceeded and not check_deadline():
                emit("Deteksi Tool", "Memilih adapter alat keamanan eksternal yang tersedia...")
                runnable_adapters, adapter_skipped = self.adapter_manager.select_adapters(
                    target.target_type,
                    config.profile,
                    requested_tools=config.enabled_tools,
                    offline=config.offline,
                )
                tools_skipped.extend(adapter_skipped)

                for adapter in runnable_adapters:
                    tool_timeout = bounded_timeout()
                    if tool_timeout is None:
                        tools_skipped.append(
                            {
                                "tool": adapter.metadata.name,
                                "reason": "Batas waktu total pemindaian tercapai.",
                            }
                        )
                        continue
                    emit("Menjalankan Tool", f"{adapter.metadata.display_name}...")
                    res = adapter.execute(
                        target,
                        profile=config.profile,
                        timeout=tool_timeout,
                        rate_limit_rps=config.rate_limit_rps,
                        offline=config.offline,
                        cancel_event=cancel_event,
                    )
                    record_result(res)
                    check_deadline()

            # 5. Deduplicate, correlate & prioritize findings
            emit(
                "Analisis Risiko",
                "Menormalisasi, mendeduplikasi, mengorelasikan, dan memprioritaskan temuan...",
            )
            deduped = deduplicate_findings(all_findings)
            _assign_scan_finding_ids(deduped, scan_id)
            correlated, correlation_groups = correlate_findings(deduped)
            prioritized = prioritize_findings(correlated, external_exposure=not target.is_internal)

            if not tools_executed:
                status = ScanStatus.PARTIAL
                limitations.append(
                    "Tidak ada engine atau tool eksternal yang dapat dijalankan (mungkin mode offline atau tool belum tersedia)."
                )
            elif deadline_exceeded or any_tool_failed:
                status = ScanStatus.PARTIAL
            else:
                status = ScanStatus.COMPLETED

        except (ScanCancelledError, KeyboardInterrupt):
            status = ScanStatus.CANCELLED
            limitations.append("Pemindaian dihentikan/dibatalkan sebelum seluruh tahap selesai.")
            prioritized = prioritize_findings(
                deduplicate_findings(all_findings), external_exposure=not target.is_internal
            )
            _assign_scan_finding_ids(prioritized, scan_id)

        finished_wall = datetime.now(UTC)
        duration = round(time.monotonic() - start_mono, 3)

        severity_counts = {s.value: 0 for s in Severity}
        category_counts: dict[str, int] = {}
        for f in prioritized:
            severity_counts[f.severity.value] += 1
            category_counts[f.category] = category_counts.get(f.category, 0) + 1

        limitations.append(
            "Pemindaian otomatis tidak menjamin seluruh kerentanan terdeteksi; verifikasi manual tetap dianjurkan."
        )

        record = ScanRecord(
            scan_id=scan_id,
            target=config.target,
            normalized_target=target.normalized,
            target_type=target.target_type,
            profile=config.profile,
            status=status,
            started_at=start_wall,
            finished_at=finished_wall,
            duration_seconds=duration,
            antxs_version=__version__,
            scope_summary=locked_scope.model_dump(mode="json", exclude_none=True),
            authorization_recorded=locked_scope.authorization_granted,
            authorization_reference=locked_scope.authorization_reference,
            tools_executed=tools_executed,
            tools_skipped=tools_skipped,
            severity_counts=severity_counts,
            category_counts=category_counts,
            correlation_groups=correlation_groups,
            total_findings=len(prioritized),
            limitations=list(dict.fromkeys(limitations)),
            errors=errors,
            findings=prioritized,
        )

        # 6. Persist locally to SQLite
        emit("Menyimpan Hasil", "Menyimpan riwayat dan temuan ke database SQLite lokal...")
        self.db.save_scan(record)

        # 7. Generate local reports
        if config.generate_reports and status != ScanStatus.CANCELLED:
            emit("Membuat Laporan", f"Format: {', '.join(config.report_formats)}")
            report_paths = self.reporter.generate(record, formats=config.report_formats)
            record.report_paths = report_paths
            self.db.update_report_paths(record.scan_id, report_paths)

        _logger.info(
            "scan_finished id=%s target=%s profile=%s status=%s findings=%d duration=%.2fs",
            record.scan_id,
            record.normalized_target,
            record.profile.value,
            record.status.value,
            record.total_findings,
            record.duration_seconds,
        )
        return record
