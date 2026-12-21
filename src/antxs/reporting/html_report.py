"""Self-contained, offline, escaped HTML report generator (zero external CDNs)."""

from __future__ import annotations

import html
from pathlib import Path

from antxs.core.models import ScanRecord, Severity
from antxs.intelligence.catalog import INTELLIGENCE_SOURCES, INTELLIGENCE_VERSION
from antxs.security.permissions import secure_file_permissions

_SEV_COLORS = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH: "#ea580c",
    Severity.MEDIUM: "#ca8a04",
    Severity.LOW: "#2563eb",
    Severity.INFORMATIONAL: "#475569",
}


def generate_html_report(scan: ScanRecord, output_path: Path) -> Path:
    """Render a clean, responsive, fully self-contained offline HTML report."""
    esc = html.escape
    counts = {s.value: scan.severity_counts.get(s.value, 0) for s in Severity}

    finding_rows = []
    for f in scan.findings:
        color = _SEV_COLORS[f.severity]
        cwe_text = ", ".join(esc(c) for c in (f.cve_ids + f.cwe_ids)) or "-"
        owasp_text = "<br>".join(esc(o) for o in (f.owasp_top10 + f.owasp_api)) or "-"
        tools_text = ", ".join(esc(t) for t in (f.discovery_tools or [f.discovery_tool]))
        finding_rows.append(
            f"""
            <article class="finding-card">
              <div class="finding-head">
                <span class="badge" style="background:{color}">{esc(f.severity.value)}</span>
                <span class="fid">{esc(f.finding_id)}</span>
                <span class="score">Risk: {f.risk_score:.1f}/10</span>
                <span class="status">{esc(f.verification_status.value)}</span>
                <span class="status">{esc(f.category)}</span>
                {f'<span class="status">{esc(f.correlation_group_id)}</span>' if f.correlation_group_id else ""}
              </div>
              <h3>{esc(f.title)}</h3>
              <p class="meta"><strong>Lokasi:</strong> <code>{esc(f.location)}</code> | <strong>Aset:</strong> {esc(f.affected_asset)} | <strong>Tool:</strong> {tools_text} | <strong>Metode:</strong> {esc(f.detection_method)} | <strong>Confidence:</strong> {esc(f.confidence.value)}</p>
              <p><strong>Deskripsi:</strong> {esc(f.description)}</p>
              <p><strong>Dampak:</strong> {esc(f.impact)}</p>
              <p><strong>Rekomendasi Perbaikan:</strong> {esc(f.remediation)}</p>
              {f"<p><strong>Catatan Korelasi:</strong> {esc(f.correlation_note)}</p>" if f.correlation_note else ""}
              <div class="grid-2">
                <div><strong>CVE/CWE:</strong> {cwe_text}</div>
                <div><strong>OWASP:</strong> {owasp_text}</div>
              </div>
              {f'<pre class="evidence">{esc(f.evidence)}</pre>' if f.evidence else ""}
            </article>
            """
        )

    findings_html = (
        "\n".join(finding_rows)
        or '<p class="empty">Tidak ada temuan keamanan tercatat pada pemindaian ini.</p>'
    )

    tools_exec_rows = (
        "".join(
            f"<tr><td>{esc(str(t.get('tool', '-')))}</td><td>{esc(str(t.get('version') or '-'))}</td>"
            f"<td>{esc(str(t.get('status', '-')))}</td><td>{esc(str(t.get('duration', '-')))}s</td>"
            f"<td>{esc(str(t.get('findings_count', 0)))}</td></tr>"
            for t in scan.tools_executed
        )
        or '<tr><td colspan="5">Tidak ada data eksekusi tool.</td></tr>'
    )

    limitations_html = (
        "".join(f"<li>{esc(lim)}</li>" for lim in scan.limitations)
        or "<li>Tidak ada keterbatasan tambahan tercatat.</li>"
    )
    intel_html = "".join(
        f"<li><strong>{esc(k)}:</strong> {esc(v)}</li>" for k, v in INTELLIGENCE_SOURCES.items()
    )

    corr_html = (
        "".join(
            f"<div class='finding-card'><strong>{esc(str(g.get('group_id', '-')))} "
            f"[{esc(str(g.get('combined_risk', '-')))}] — {esc(str(g.get('title', '-')))}</strong>"
            f"<p class='meta'>{esc(str(g.get('explanation', '-')))}</p></div>"
            for g in scan.correlation_groups
        )
        or "<p class='empty'>Tidak ada rantai korelasi lintas-temuan yang terbentuk.</p>"
    )

    doc = f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
  <title>Laporan Keamanan ANTXS — {esc(scan.normalized_target)}</title>
  <style>
    :root {{ --bg:#0f172a; --panel:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; --accent:#38bdf8; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; padding:24px; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.55; }}
    .container {{ max-width:1100px; margin:0 auto; }}
    header {{ background:linear-gradient(135deg,#0f172a,#1e293b); border:1px solid var(--border); border-radius:12px; padding:24px; margin-bottom:20px; }}
    header h1 {{ margin:0 0 6px; font-size:1.75rem; color:var(--accent); }}
    header p {{ margin:0; color:var(--muted); }}
    .kpi-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:12px; margin-bottom:20px; }}
    .kpi {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:14px; text-align:center; }}
    .kpi .num {{ font-size:1.8rem; font-weight:700; display:block; }}
    .kpi .lbl {{ font-size:0.78rem; color:var(--muted); letter-spacing:.05em; }}
    section {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:18px; }}
    h2 {{ margin:0 0 12px; font-size:1.15rem; border-bottom:1px solid var(--border); padding-bottom:8px; color:var(--accent); }}
    table {{ width:100%; border-collapse:collapse; font-size:0.9rem; }}
    th,td {{ border-bottom:1px solid var(--border); padding:8px 10px; text-align:left; }}
    th {{ color:var(--muted); font-weight:600; }}
    .finding-card {{ background:#0f172a; border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:14px; }}
    .finding-head {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:8px; font-size:0.8rem; }}
    .badge {{ color:#fff; padding:3px 9px; border-radius:999px; font-weight:700; letter-spacing:.04em; }}
    .fid,.score,.status {{ background:#1e293b; border:1px solid var(--border); padding:2px 8px; border-radius:6px; color:var(--muted); }}
    .meta {{ color:var(--muted); font-size:0.88rem; }}
    .grid-2 {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; font-size:0.88rem; margin-top:8px; }}
    .evidence {{ background:#020617; border:1px solid var(--border); border-radius:8px; padding:10px; overflow-x:auto; font-size:0.82rem; color:#cbd5e1; white-space:pre-wrap; word-break:break-word; }}
    code {{ background:#1e293b; padding:1px 5px; border-radius:4px; font-size:0.88em; }}
    footer {{ color:var(--muted); font-size:0.8rem; text-align:center; margin-top:24px; }}
  </style>
</head>
<body>
<div class="container">
  <header>
    <h1>ANTXS — Laporan Asesmen Keamanan</h1>
    <p>Target: <strong>{esc(scan.normalized_target)}</strong> | Scan ID: <code>{esc(scan.scan_id)}</code> | Profil: <strong>{esc(scan.profile.value.upper())}</strong> | Status: <strong>{esc(scan.status.value.upper())}</strong></p>
    <p>Waktu: {esc(scan.started_at.isoformat())} | Durasi: {scan.duration_seconds:.2f}s | Versi ANTXS: {esc(scan.antxs_version)}</p>
  </header>

  <div class="kpi-grid">
    <div class="kpi"><span class="num" style="color:#f87171">{counts["CRITICAL"]}</span><span class="lbl">CRITICAL</span></div>
    <div class="kpi"><span class="num" style="color:#fb923c">{counts["HIGH"]}</span><span class="lbl">HIGH</span></div>
    <div class="kpi"><span class="num" style="color:#facc15">{counts["MEDIUM"]}</span><span class="lbl">MEDIUM</span></div>
    <div class="kpi"><span class="num" style="color:#60a5fa">{counts["LOW"]}</span><span class="lbl">LOW</span></div>
    <div class="kpi"><span class="num" style="color:#94a3b8">{counts["INFORMATIONAL"]}</span><span class="lbl">INFORMATIONAL</span></div>
    <div class="kpi"><span class="num" style="color:#38bdf8">{scan.total_findings}</span><span class="lbl">TOTAL TEMUAN</span></div>
  </div>

  <section>
    <h2>1. Ringkasan Eksekutif &amp; Ruang Lingkup</h2>
    <p>Laporan ini dibuat secara <strong>lokal dan offline</strong> oleh ANTXS tanpa mengirim data pemindaian atau kode sumber ke layanan eksternal. Seluruh bukti yang berpotensi memuat kredensial telah disamarkan (redacted).</p>
    <ul>
      <li><strong>Target Normalisasi:</strong> {esc(scan.normalized_target)} ({esc(scan.target_type.value)})</li>
      <li><strong>Otorisasi Tercatat:</strong> {"Ya (" + esc(scan.authorization_reference or "eksplisit") + ")" if scan.authorization_recorded else "Profil aman default"}</li>
      <li><strong>Ringkasan Scope:</strong> <code>{esc(str(scan.scope_summary))}</code></li>
    </ul>
  </section>

  <section>
    <h2>2. Tool dan Versi yang Dijalankan</h2>
    <table>
      <thead><tr><th>Tool</th><th>Versi</th><th>Status</th><th>Durasi</th><th>Temuan</th></tr></thead>
      <tbody>{tools_exec_rows}</tbody>
    </table>
  </section>

  <section>
    <h2>3. Korelasi Risiko Lintas-Temuan ({len(scan.correlation_groups)})</h2>
    {corr_html}
  </section>

  <section>
    <h2>4. Temuan Keamanan ({scan.total_findings})</h2>
    {findings_html}
  </section>

  <section>
    <h2>5. Metodologi, Keterbatasan &amp; Referensi Standar</h2>
    <p><strong>Metodologi:</strong> Penggabungan engine defensif bawaan ANTXS dan adapter alat Linux/Kali yang tersedia, dengan pembatasan scope ketat, validasi argumen <code>shell=False</code>, deduplikasi lintas alat, dan pemetaan standar berbasis CWE.</p>
    <p><strong>Keterbatasan Pemindaian:</strong></p>
    <ul>{limitations_html}</ul>
    <p><strong>Sumber Klasifikasi ({esc(INTELLIGENCE_VERSION)}):</strong></p>
    <ul>{intel_html}</ul>
    <p><em>Catatan: Tidak ada pemindai otomatis yang dapat menjamin ketiadaan seluruh kerentanan. Verifikasi manual oleh engineer keamanan tetap direkomendasikan sebelum tindakan perbaikan kritis.</em></p>
  </section>

  <footer>ANTXS v{esc(scan.antxs_version)} — Simple to Use. Powerful Under the Hood. | Local-First Privacy Architecture</footer>
</div>
</body>
</html>
"""
    output_path.write_text(doc, encoding="utf-8")
    secure_file_permissions(output_path)
    return output_path
