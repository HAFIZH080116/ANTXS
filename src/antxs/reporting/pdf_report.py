"""Offline PDF report generator using ReportLab (no external resources)."""

from __future__ import annotations

from pathlib import Path

from antxs.core.exceptions import ReportError
from antxs.core.models import ScanRecord, Severity
from antxs.security.permissions import secure_file_permissions


def generate_pdf_report(scan: ScanRecord, output_path: Path) -> Path:
    """Create a structured local PDF security report via ReportLab."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import cm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:
        raise ReportError(
            "Dependensi PDF (reportlab) belum terpasang.",
            hint="Pasang opsional di venv: pip install reportlab (atau gunakan format html/json/sarif).",
        ) from exc

    import html

    esc = html.escape
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ANTXSTitle", parent=styles["Heading1"], textColor=colors.HexColor("#0f172a"), spaceAfter=8
    )
    h2_style = ParagraphStyle(
        "ANTXSH2",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#0369a1"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle("ANTXSBody", parent=styles["Normal"], fontSize=9, leading=13)
    small_style = ParagraphStyle(
        "ANTXSSmall",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#334155"),
    )

    story = [
        Paragraph("ANTXS — Laporan Asesmen Keamanan", title_style),
        Paragraph(
            f"<b>Target:</b> {esc(scan.normalized_target)} &nbsp;|&nbsp; "
            f"<b>Scan ID:</b> {esc(scan.scan_id)} &nbsp;|&nbsp; "
            f"<b>Profil:</b> {esc(scan.profile.value.upper())}",
            body_style,
        ),
        Paragraph(
            f"<b>Status:</b> {esc(scan.status.value.upper())} &nbsp;|&nbsp; "
            f"<b>Waktu:</b> {esc(scan.started_at.isoformat())} &nbsp;|&nbsp; "
            f"<b>Durasi:</b> {scan.duration_seconds:.2f} detik",
            body_style,
        ),
        Spacer(1, 0.4 * cm),
        Paragraph("1. Ringkasan Distribusi Tingkat Risiko", h2_style),
    ]

    summary_rows = [
        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "TOTAL"],
        [
            str(scan.severity_counts.get(Severity.CRITICAL.value, 0)),
            str(scan.severity_counts.get(Severity.HIGH.value, 0)),
            str(scan.severity_counts.get(Severity.MEDIUM.value, 0)),
            str(scan.severity_counts.get(Severity.LOW.value, 0)),
            str(scan.severity_counts.get(Severity.INFORMATIONAL.value, 0)),
            str(scan.total_findings),
        ],
    ]
    tbl = Table(summary_rows, hAlign="LEFT", colWidths=[2.7 * cm] * 6)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(tbl)

    story.append(Paragraph("2. Tool yang Dijalankan", h2_style))
    tool_rows = [["Tool", "Versi", "Status", "Durasi", "Temuan"]]
    for t in scan.tools_executed:
        tool_rows.append(
            [
                str(t.get("tool", "-")),
                str(t.get("version") or "-"),
                str(t.get("status", "-")),
                f"{t.get('duration', '-')}s",
                str(t.get("findings_count", 0)),
            ]
        )
    t_tbl = Table(
        tool_rows, hAlign="LEFT", colWidths=[4.2 * cm, 3 * cm, 3 * cm, 2.5 * cm, 2.5 * cm]
    )
    t_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(t_tbl)

    story.append(Paragraph(f"3. Rincian Temuan Keamanan ({scan.total_findings})", h2_style))
    if not scan.findings:
        story.append(Paragraph("Tidak ada temuan keamanan tercatat.", body_style))
    for f in scan.findings:
        story.append(
            Paragraph(
                f"<b>[{esc(f.severity.value)}] {esc(f.title)}</b> ({esc(f.finding_id)}, Risk {f.risk_score:.1f}/10)",
                body_style,
            )
        )
        story.append(
            Paragraph(
                f"<b>Lokasi:</b> {esc(f.location)} | <b>Kategori:</b> {esc(f.category)} | "
                f"<b>Metode:</b> {esc(f.detection_method)} | "
                f"<b>Tool:</b> {esc(', '.join(f.discovery_tools or [f.discovery_tool]))} | "
                f"<b>Status:</b> {esc(f.verification_status.value)}<br/>"
                f"<b>Deskripsi:</b> {esc(f.description)}<br/>"
                f"<b>Dampak:</b> {esc(f.impact)}<br/>"
                f"<b>Remediasi:</b> {esc(f.remediation)}",
                small_style,
            )
        )
        if f.correlation_group_id:
            story.append(
                Paragraph(
                    f"<b>Korelasi ({esc(f.correlation_group_id)}):</b> {esc(f.correlation_note or '-')}",
                    small_style,
                )
            )
        if f.owasp_top10 or f.cwe_ids:
            story.append(
                Paragraph(
                    f"<b>Klasifikasi:</b> {esc(', '.join(f.cve_ids + f.cwe_ids + f.owasp_top10))}",
                    small_style,
                )
            )
        story.append(Spacer(1, 0.25 * cm))

    story.append(Paragraph("4. Keterbatasan & Metodologi", h2_style))
    story.append(
        Paragraph(
            "Laporan dihasilkan secara lokal oleh ANTXS tanpa transmisi data keluar. "
            "Bukti yang berpotensi memuat rahasia telah disamarkan secara otomatis. "
            "Hasil pemindaian otomatis tidak menjamin ketiadaan seluruh kerentanan.",
            small_style,
        )
    )
    for lim in scan.limitations:
        story.append(Paragraph(f"- {esc(lim)}", small_style))

    pdf_doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=1.8 * cm,
        bottomMargin=1.8 * cm,
        title=f"ANTXS Report - {scan.normalized_target}",
        author="ANTXS Local Assessment Platform",
    )
    pdf_doc.build(story)
    secure_file_permissions(output_path)
    return output_path
