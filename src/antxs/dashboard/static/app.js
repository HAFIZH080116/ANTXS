"use strict";

function el(tag, attrs, children) {
  const node = document.createElement(tag);
  if (attrs) {
    Object.entries(attrs).forEach(([k, v]) => {
      if (k === "className") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v);
    });
  }
  (children || []).forEach((child) => {
    if (typeof child === "string") node.appendChild(document.createTextNode(child));
    else if (child) node.appendChild(child);
  });
  return node;
}

function switchTab(name) {
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${name}`));
}

async function loadOverview() {
  const res = await fetch("/api/overview");
  const data = await res.json();
  document.getElementById("version-badge").textContent = `v${data.antxs_version} · Local`;
  const sev = data.stats.open_severity_counts || {};
  const kpis = [
    ["TOTAL SCAN", data.stats.total_scans || 0, "#38bdf8"],
    ["CRITICAL", sev.CRITICAL || 0, "#ef4444"],
    ["HIGH", sev.HIGH || 0, "#f97316"],
    ["MEDIUM", sev.MEDIUM || 0, "#eab308"],
    ["LOW", sev.LOW || 0, "#3b82f6"],
    ["KORELASI", data.latest_correlation_count || 0, "#a855f7"],
    ["TOOL SIAP", (data.tool_counts.builtin || 0) + (data.tool_counts.available || 0), "#22c55e"],
  ];
  const grid = document.getElementById("kpi-grid");
  grid.replaceChildren();
  kpis.forEach(([label, val, color]) => {
    const num = el("span", { className: "val", text: String(val) });
    num.style.color = color;
    grid.appendChild(el("div", { className: "kpi" }, [num, el("span", { className: "lbl", text: label })]));
  });

  const catRow = document.getElementById("category-tags");
  catRow.replaceChildren();
  const entries = Object.entries(data.latest_categories || {});
  if (!entries.length) {
    catRow.appendChild(el("span", { className: "muted", text: "Belum ada data kategori pada scan terbaru." }));
  } else {
    entries.sort((a, b) => b[1] - a[1]).forEach(([cat, count]) => {
      catRow.appendChild(el("span", { className: "tag", text: `${cat}: ${count}` }));
    });
  }
}

async function loadScans() {
  const res = await fetch("/api/scans");
  const scans = await res.json();
  const tbody = document.getElementById("scans-tbody");
  const baseSel = document.getElementById("compare-base");
  const targetSel = document.getElementById("compare-target");
  tbody.replaceChildren();
  baseSel.replaceChildren();
  targetSel.replaceChildren();
  if (!scans.length) {
    tbody.appendChild(el("tr", {}, [el("td", { colspan: "7", className: "muted", text: "Belum ada pemindaian. Jalankan `antxs scan <target>` dari terminal." })]));
    return;
  }
  scans.forEach((s, idx) => {
    const label = `${s.scan_id} (${s.normalized_target})`;
    const optBase = el("option", { value: s.scan_id, text: label });
    const optTarget = el("option", { value: s.scan_id, text: label });
    if (idx === 1 || (scans.length === 1 && idx === 0)) optBase.selected = true;
    if (idx === 0) optTarget.selected = true;
    baseSel.appendChild(optBase);
    targetSel.appendChild(optTarget);

    const links = el("td");
    Object.keys(s.report_paths || {}).forEach((fmt) => {
      links.appendChild(el("a", { className: "btn btn-sm", href: `/reports/${encodeURIComponent(s.scan_id)}/${encodeURIComponent(fmt)}`, target: "_blank", rel: "noopener noreferrer", text: fmt.toUpperCase() }));
    });
    const inspectBtn = el("button", { className: "btn btn-sm", text: "Lihat Temuan", onclick: () => openScan(s.scan_id) });
    tbody.appendChild(el("tr", {}, [
      el("td", { text: s.scan_id }),
      el("td", { text: s.normalized_target }),
      el("td", { text: s.profile.toUpperCase() }),
      el("td", { text: s.status.toUpperCase() }),
      el("td", { text: String(s.total_findings) }),
      links,
      el("td", {}, [inspectBtn]),
    ]));
  });
}

async function runCompare() {
  const base = document.getElementById("compare-base").value;
  const target = document.getElementById("compare-target").value;
  const out = document.getElementById("compare-result");
  out.replaceChildren();
  if (!base || !target) {
    out.appendChild(el("p", { className: "muted", text: "Pilih dua pemindaian terlebih dahulu." }));
    return;
  }
  const res = await fetch(`/api/compare?base=${encodeURIComponent(base)}&target=${encodeURIComponent(target)}`);
  if (!res.ok) {
    out.appendChild(el("p", { className: "muted", text: "Gagal membandingkan pemindaian." }));
    return;
  }
  const diff = await res.json();
  out.appendChild(el("div", { className: "tag-row" }, [
    el("span", { className: "tag", text: `Baru: ${diff.new_count}` }),
    el("span", { className: "tag", text: `Terselesaikan: ${diff.resolved_count}` }),
    el("span", { className: "tag", text: `Tetap Ada: ${diff.persistent_count}` }),
  ]));
  const mkList = (title, items) => {
    const box = el("div", { className: "corr-card" }, [el("h3", { text: title })]);
    if (!items.length) {
      box.appendChild(el("p", { className: "muted", text: "Tidak ada." }));
    } else {
      const ul = el("ul");
      items.forEach((it) => ul.appendChild(el("li", { text: `[${it.severity}] (${it.category}) ${it.title} — ${it.location}` })));
      box.appendChild(ul);
    }
    return box;
  };
  out.appendChild(mkList(`Temuan Baru (${diff.new_count})`, diff.new_findings));
  out.appendChild(mkList(`Temuan Tidak Lagi Muncul (${diff.resolved_count})`, diff.resolved_findings));
}

async function openScan(scanId) {
  switchTab("findings");
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
  if (!res.ok) return;
  const scan = await res.json();
  document.getElementById("findings-heading").textContent = `Temuan — ${scan.normalized_target} (${scan.total_findings})`;
  const rLinks = document.getElementById("active-report-links");
  rLinks.replaceChildren();
  Object.keys(scan.report_paths || {}).forEach((fmt) => {
    rLinks.appendChild(el("a", { className: "btn btn-sm", href: `/reports/${encodeURIComponent(scan.scan_id)}/${encodeURIComponent(fmt)}`, target: "_blank", rel: "noopener noreferrer", text: `Unduh ${fmt.toUpperCase()}` }));
  });

  const corrBox = document.getElementById("correlation-container");
  corrBox.replaceChildren();
  const groups = scan.correlation_groups || [];
  if (groups.length) {
    groups.forEach((g) => {
      corrBox.appendChild(el("div", { className: "corr-card" }, [
        el("strong", { text: `${g.group_id} [${g.combined_risk}] — ${g.title} (${g.finding_count} temuan)` }),
        el("p", { className: "meta", text: g.explanation }),
      ]));
    });
  } else {
    corrBox.appendChild(el("p", { className: "muted", text: "Tidak ada rantai korelasi lintas-temuan pada pemindaian ini." }));
  }
  const executed = scan.tools_executed || [];
  if (executed.length) {
    const engineRow = el("div", { className: "tag-row" });
    executed.forEach((t) => engineRow.appendChild(el("span", { className: "tag", text: `${t.tool}: ${t.findings_count} temuan (${t.status})` })));
    corrBox.appendChild(engineRow);
  }

  const container = document.getElementById("findings-container");
  container.replaceChildren();
  if (!scan.findings.length) {
    container.appendChild(el("p", { className: "muted", text: "Tidak ada temuan tercatat pada pemindaian ini." }));
    return;
  }
  const statuses = ["suspected", "potential", "not_verified", "confirmed", "informational", "false_positive", "accepted_risk", "remediated"];
  scan.findings.forEach((f) => {
    const select = el("select");
    statuses.forEach((st) => {
      const opt = el("option", { value: st, text: st });
      if (f.verification_status === st) opt.selected = true;
      select.appendChild(opt);
    });
    const noteInput = el("input", { type: "text", placeholder: "Catatan remediasi / verifikasi...", value: f.review_note || "" });
    const saveMsg = el("span", { className: "muted", text: "" });
    const saveBtn = el("button", {
      className: "btn",
      text: "Simpan Status",
      onclick: async () => {
        const r = await fetch(`/api/findings/${encodeURIComponent(f.finding_id)}/review`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: select.value, note: noteInput.value || null }),
        });
        saveMsg.textContent = r.ok ? "Tersimpan" : "Gagal";
        if (r.ok) loadOverview();
      },
    });
    const tags = [
      el("span", { className: `badge sev-${f.severity}`, text: f.severity }),
      el("span", { className: "tag", text: f.category || "general" }),
      el("span", { className: "tag", text: f.verification_status }),
      f.correlation_group_id ? el("span", { className: "tag tag-corr", text: f.correlation_group_id }) : null,
      el("span", { className: "meta", text: `${f.finding_id} · Risk ${Number(f.risk_score).toFixed(1)}/10 · Confidence: ${f.confidence}` }),
    ];
    const card = el("article", { className: "finding" }, [
      el("div", { className: "finding-top" }, tags),
      el("h3", { text: f.title }),
      el("p", { className: "meta", text: `Lokasi: ${f.location} | Metode: ${f.detection_method || "heuristic"} | Tool: ${(f.discovery_tools || [f.discovery_tool]).join(", ")}` }),
      el("p", { text: f.description }),
      f.correlation_note ? el("p", { className: "meta", text: `Korelasi: ${f.correlation_note}` }) : null,
      el("p", {}, [el("strong", { text: "Remediasi: " }), f.remediation]),
      f.evidence ? el("pre", { className: "evidence", text: f.evidence }) : null,
      el("div", { className: "review-bar" }, [select, noteInput, saveBtn, saveMsg]),
    ]);
    container.appendChild(card);
  });
}

async function loadTools() {
  const res = await fetch("/api/tools");
  const tools = await res.json();
  const tbody = document.getElementById("tools-tbody");
  tbody.replaceChildren();
  tools.forEach((t) => {
    tbody.appendChild(el("tr", {}, [
      el("td", { text: t.name }),
      el("td", { text: t.category }),
      el("td", { className: `status-${t.status}`, text: t.status.toUpperCase() }),
      el("td", { text: t.version || "-" }),
      el("td", { className: "muted", text: (t.status_reason || t.description || "").slice(0, 90) }),
    ]));
  });
}

let _dashToken = "";

function showAuthError(message) {
  const grid = document.getElementById("kpi-grid");
  if (grid) {
    grid.replaceChildren(el("div", { className: "card" }, [el("p", { className: "muted", text: message })]));
  }
  const tbody = document.getElementById("scans-tbody");
  if (tbody) {
    tbody.replaceChildren(el("tr", {}, [el("td", { colspan: "7", className: "muted", text: message })]));
  }
  const toolsBody = document.getElementById("tools-tbody");
  if (toolsBody) {
    toolsBody.replaceChildren(el("tr", {}, [el("td", { colspan: "5", className: "muted", text: message })]));
  }
}

async function initSession() {
  const hash = window.location.hash || "";
  if (!hash.startsWith("#token=")) {
    showAuthError("Autentikasi diperlukan. Buka URL lengkap yang dicetak oleh perintah `antxs dashboard`.");
    return false;
  }
  try {
    _dashToken = decodeURIComponent(hash.slice(7)).trim();
  } catch {
    _dashToken = "";
  }
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
  if (!_dashToken) {
    showAuthError("Token sesi dashboard tidak valid atau kosong.");
    return false;
  }
  try {
    const authRes = await fetch("/api/auth", {
      method: "POST",
      headers: { "X-ANTXS-Token": _dashToken },
    });
    if (!authRes.ok) {
      _dashToken = "";
      showAuthError("Autentikasi dashboard gagal (token ditolak). Jalankan ulang `antxs dashboard`.");
      return false;
    }
    return true;
  } catch {
    _dashToken = "";
    showAuthError("Gagal menghubungi endpoint autentikasi dashboard lokal.");
    return false;
  }
}

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});
document.getElementById("compare-btn").addEventListener("click", runCompare);

initSession().then((authenticated) => {
  if (!authenticated) return;
  loadOverview();
  loadScans();
  loadTools();
});
