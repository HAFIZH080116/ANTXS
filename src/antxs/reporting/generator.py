"""Unified local ReportGenerator supporting HTML, JSON, SARIF, and PDF."""

from __future__ import annotations

from pathlib import Path

from antxs.core.exceptions import ReportError
from antxs.core.models import ScanRecord
from antxs.reporting.html_report import generate_html_report
from antxs.reporting.json_report import generate_json_report
from antxs.reporting.pdf_report import generate_pdf_report
from antxs.reporting.sarif_report import generate_sarif_report
from antxs.security.permissions import ensure_private_dir

SUPPORTED_FORMATS = ("html", "json", "sarif", "pdf")


class ReportGenerator:
    """Generates and stores assessment reports strictly on local disk."""

    def __init__(self, report_dir: Path) -> None:
        self.report_dir = ensure_private_dir(report_dir.resolve())

    def generate(self, scan: ScanRecord, formats: list[str] | None = None) -> dict[str, str]:
        """Generate requested formats for a ScanRecord and return {format: path}."""
        selected = [f.strip().lower() for f in (formats or ["html", "json"]) if f.strip()]
        generated: dict[str, str] = {}
        scan_dir = ensure_private_dir(self.report_dir / scan.scan_id)

        for fmt in selected:
            if fmt not in SUPPORTED_FORMATS:
                raise ReportError(
                    f"Format laporan tidak didukung: {fmt!r}",
                    hint=f"Format yang didukung: {', '.join(SUPPORTED_FORMATS)}.",
                )
            out_file = scan_dir / f"antxs-report.{fmt}"
            if fmt == "html":
                generate_html_report(scan, out_file)
            elif fmt == "json":
                generate_json_report(scan, out_file)
            elif fmt == "sarif":
                generate_sarif_report(scan, out_file)
            elif fmt == "pdf":
                generate_pdf_report(scan, out_file)
            generated[fmt] = str(out_file)

        return generated
