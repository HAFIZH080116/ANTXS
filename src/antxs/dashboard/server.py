"""Hardened local-only FastAPI dashboard bound exclusively to loopback."""

from __future__ import annotations

import re
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from antxs import __version__
from antxs.core.engine import ANTXSEngine
from antxs.core.models import ToolStatus, VerificationStatus

_BASE_DIR = Path(__file__).resolve().parent
_STATIC_DIR = _BASE_DIR / "static"
_TEMPLATE_DIR = _BASE_DIR / "templates"
_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1", "testserver"}
_SAFE_SCAN_ID_RE = re.compile(r"^scan-\d{8}-\d{6}-[a-f0-9]{6}$")


class ReviewUpdateRequest(BaseModel):
    status: VerificationStatus
    note: str | None = Field(default=None, max_length=1000)


def create_dashboard_app(engine: ANTXSEngine, *, auth_token: str) -> FastAPI:
    """Create a hardened offline FastAPI app requiring a non-empty local session token."""
    if not isinstance(auth_token, str) or not auth_token.strip():
        raise ValueError("auth_token dashboard wajib diisi dan tidak boleh kosong.")

    app = FastAPI(
        title="ANTXS Local Dashboard",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    def _is_authorized(request: Request) -> bool:
        hdr_tok = request.headers.get("x-antxs-token", "")
        cookie_tok = request.cookies.get("antxs_dash_token", "")
        candidate = hdr_tok or cookie_tok
        return bool(candidate) and secrets.compare_digest(candidate, auth_token)

    @app.middleware("http")
    async def security_headers_and_host_guard(request: Request, call_next: Any) -> Any:
        # DNS rebinding guard: require valid loopback Host header (supports IPv6 [::1]:port)
        raw_host = request.headers.get("host", "").strip()
        if not raw_host:
            return JSONResponse({"detail": "Header Host wajib diisi."}, status_code=403)
        try:
            parsed_host = urlparse(f"//{raw_host}")
            host_name = (parsed_host.hostname or "").lower()
            _ = parsed_host.port
        except ValueError:
            return JSONResponse({"detail": "Header Host tidak valid."}, status_code=403)
        if not host_name or host_name not in _ALLOWED_HOSTS:
            return JSONResponse({"detail": "Host ditolak (local-only dashboard)."}, status_code=403)

        # Strict CSRF Origin guard for state-changing requests
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("origin")
            if origin is not None:
                if origin.strip().lower() == "null":
                    return JSONResponse({"detail": "Origin null tidak diizinkan."}, status_code=403)
                try:
                    parsed_orig = urlparse(origin.strip())
                    orig_host = (parsed_orig.hostname or "").lower()
                except ValueError:
                    return JSONResponse({"detail": "Origin tidak valid."}, status_code=403)
                if (
                    parsed_orig.scheme.lower() not in {"http", "https"}
                    or parsed_orig.username
                    or parsed_orig.password
                    or orig_host not in _ALLOWED_HOSTS
                ):
                    return JSONResponse({"detail": "Origin tidak diizinkan."}, status_code=403)

        # Mandatory fail-closed session token guard for all API and report routes
        path = request.url.path
        if (
            (path.startswith("/api/") or path.startswith("/reports/"))
            and path != "/api/auth"
            and not _is_authorized(request)
        ):
            return JSONResponse(
                {"detail": "Token sesi dashboard tidak ada atau tidak valid."},
                status_code=401,
            )

        response = await call_next(request)
        if path.startswith("/reports/") and path.endswith("/html"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'"
            )
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        html_file = _TEMPLATE_DIR / "index.html"
        return HTMLResponse(html_file.read_text(encoding="utf-8"))

    @app.post("/api/auth")
    async def api_auth(request: Request) -> JSONResponse:
        supplied = request.headers.get("x-antxs-token", "")
        if not supplied or not secrets.compare_digest(supplied, auth_token):
            return JSONResponse({"detail": "Token sesi tidak valid."}, status_code=401)
        resp = JSONResponse({"status": "ok", "auth_required": True})
        resp.set_cookie(
            key="antxs_dash_token",
            value=auth_token,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return resp

    @app.get("/api/overview")
    async def api_overview() -> dict[str, Any]:
        stats = engine.db.get_summary_stats()
        tools = engine.list_tools(include_stubs=True)
        tool_counts = {s.value: sum(1 for t in tools if t.status == s) for s in ToolStatus}
        latest_scan = engine.db.get_latest_scan(include_findings=False)
        return {
            "antxs_version": __version__,
            "stats": stats,
            "tool_counts": tool_counts,
            "latest_categories": latest_scan.category_counts if latest_scan else {},
            "latest_correlation_count": (len(latest_scan.correlation_groups) if latest_scan else 0),
            "local_only": True,
            "telemetry_enabled": False,
        }

    @app.get("/api/compare")
    async def api_compare_scans(base: str, target: str) -> dict[str, Any]:
        if not _SAFE_SCAN_ID_RE.match(base) or not _SAFE_SCAN_ID_RE.match(target):
            raise HTTPException(status_code=400, detail="Format Scan ID tidak valid.")
        base_scan = engine.db.get_scan(base, include_findings=True)
        target_scan = engine.db.get_scan(target, include_findings=True)
        if not base_scan or not target_scan:
            raise HTTPException(status_code=404, detail="Salah satu Scan ID tidak ditemukan.")
        base_map = {f.fingerprint: f for f in base_scan.findings}
        target_map = {f.fingerprint: f for f in target_scan.findings}
        new_keys = set(target_map) - set(base_map)
        resolved_keys = set(base_map) - set(target_map)
        persistent_keys = set(base_map) & set(target_map)
        return {
            "base": {
                "scan_id": base_scan.scan_id,
                "target": base_scan.normalized_target,
                "total_findings": base_scan.total_findings,
                "severity_counts": base_scan.severity_counts,
            },
            "target": {
                "scan_id": target_scan.scan_id,
                "target": target_scan.normalized_target,
                "total_findings": target_scan.total_findings,
                "severity_counts": target_scan.severity_counts,
            },
            "new_count": len(new_keys),
            "resolved_count": len(resolved_keys),
            "persistent_count": len(persistent_keys),
            "new_findings": [
                {
                    "finding_id": target_map[k].finding_id,
                    "title": target_map[k].title,
                    "severity": target_map[k].severity.value,
                    "category": target_map[k].category,
                    "location": target_map[k].location,
                }
                for k in sorted(new_keys)
            ],
            "resolved_findings": [
                {
                    "finding_id": base_map[k].finding_id,
                    "title": base_map[k].title,
                    "severity": base_map[k].severity.value,
                    "category": base_map[k].category,
                    "location": base_map[k].location,
                }
                for k in sorted(resolved_keys)
            ],
        }

    @app.get("/api/scans")
    async def api_scans(limit: int = 50) -> list[dict[str, Any]]:
        scans = engine.db.list_scans(limit=max(1, min(limit, 200)))
        return [s.model_dump(mode="json") for s in scans]

    @app.get("/api/scans/{scan_id}")
    async def api_scan_detail(scan_id: str) -> dict[str, Any]:
        scan = engine.db.get_scan(scan_id, include_findings=True)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan tidak ditemukan.")
        return scan.model_dump(mode="json")

    @app.post("/api/findings/{finding_id}/review")
    async def api_review_finding(finding_id: str, body: ReviewUpdateRequest) -> dict[str, str]:
        updated = engine.db.update_finding_review(finding_id, body.status, body.note)
        if not updated:
            raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
        return {"status": "ok", "finding_id": finding_id, "verification_status": body.status.value}

    @app.get("/api/tools")
    async def api_tools() -> list[dict[str, Any]]:
        tools = engine.list_tools(include_stubs=True)
        return [t.model_dump(mode="json") for t in tools]

    @app.get("/reports/{scan_id}/{fmt}")
    async def download_report(scan_id: str, fmt: str) -> FileResponse:
        if not _SAFE_SCAN_ID_RE.match(scan_id) or fmt not in {"html", "json", "sarif", "pdf"}:
            raise HTTPException(status_code=400, detail="Parameter laporan tidak valid.")
        report_root = engine.config_manager.report_dir.resolve()
        candidate = (report_root / scan_id / f"antxs-report.{fmt}").resolve()
        # Strict containment check prevents any path traversal
        if report_root not in candidate.parents or not candidate.is_file():
            raise HTTPException(status_code=404, detail="File laporan tidak ditemukan.")
        media_types = {
            "html": "text/html; charset=utf-8",
            "json": "application/json",
            "sarif": "application/json",
            "pdf": "application/pdf",
        }
        return FileResponse(
            path=str(candidate), media_type=media_types[fmt], filename=candidate.name
        )

    return app
