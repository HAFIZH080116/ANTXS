#!/usr/bin/env python3
"""Transparent pip-audit JSON policy wrapper for ANTXS CI.

Never hides raw pip-audit output and never uses --ignore-vuln / continue-on-error.
Allows ONLY a single, exact, unexpired temporary risk exception documented in
docs/security/dependency-risk-acceptance.md after verifying reachability and
dependency-graph invariants.
"""

from __future__ import annotations

import datetime as dt
import importlib.metadata
import json
import os
import pathlib
import re
import subprocess  # nosec B404
import sys
from collections.abc import Iterable
from typing import Any

ALLOWED_PACKAGE = "pillow"
ALLOWED_VERSION = "13.0.0"
ALLOWED_CVE = "CVE-2026-137940"
ALLOWED_GHSA = "GHSA-rr9w-vmjp-9cg9"
ALLOWED_PARENTS = frozenset({"reportlab"})
EXPIRY_DATE = dt.date(2027, 1, 7)

_SRC_FORBIDDEN_RE = re.compile(
    r"\b(?:ImageMath|_imagingmath|lambda_eval)\b"
    r"|\bfrom\s+PIL\b|\bimport\s+PIL\b|\bpillow\b"
    r"|\bimportlib\.import_module\b|\b__import__\b"
)
_REPORTLAB_FORBIDDEN_RE = re.compile(r"\b(?:ImageMath|_imagingmath|lambda_eval)\b")
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _parse_req_name(req: str) -> str | None:
    match = _REQ_NAME_RE.match(req)
    return _normalize_pkg(match.group(1)) if match else None


def find_pillow_dependents(
    distributions: Iterable[importlib.metadata.Distribution] | None = None,
) -> set[str]:
    """Return normalized names of installed packages declaring a dependency on pillow."""
    dists = (
        list(importlib.metadata.distributions()) if distributions is None else list(distributions)
    )
    dependents: set[str] = set()
    for dist in dists:
        dist_name = dist.name
        if not dist_name:
            continue
        for req in dist.requires or ():
            if _parse_req_name(req) == ALLOWED_PACKAGE:
                dependents.add(_normalize_pkg(dist_name))
    return dependents


def scan_source_for_imagemath(src_root: pathlib.Path) -> list[str]:
    """Return file:line hits if ANTXS source references PIL/ImageMath/dynamic imports."""
    hits: list[str] = []
    if not src_root.is_dir():
        return [f"missing-src-dir:{src_root}"]
    for py_file in sorted(src_root.rglob("*.py")):
        text = py_file.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _SRC_FORBIDDEN_RE.search(line):
                hits.append(f"{py_file.relative_to(src_root)}:{lineno}: {line.strip()[:120]}")
    return hits


def scan_reportlab_for_imagemath(reportlab_dir: pathlib.Path | None = None) -> list[str]:
    """Return file:line hits if installed reportlab references ImageMath/_imagingmath."""
    if reportlab_dir is None:
        try:
            dist = importlib.metadata.distribution("reportlab")
        except importlib.metadata.PackageNotFoundError:
            return []
        reportlab_dir = pathlib.Path(str(dist.locate_file("reportlab")))
    if not reportlab_dir.is_dir():
        return [f"missing-reportlab-dir:{reportlab_dir}"]
    hits: list[str] = []
    for py_file in sorted(reportlab_dir.rglob("*.py")):
        text = py_file.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _REPORTLAB_FORBIDDEN_RE.search(line):
                hits.append(f"{py_file.relative_to(reportlab_dir)}:{lineno}: {line.strip()[:120]}")
    return hits


def _extract_vulns(payload: Any) -> tuple[list[dict[str, Any]], str | None]:
    if not isinstance(payload, dict) or not isinstance(payload.get("dependencies"), list):
        return [], "Format JSON pip-audit tidak valid (key 'dependencies' tidak berupa list)."
    found: list[dict[str, Any]] = []
    for dep in payload["dependencies"]:
        if not isinstance(dep, dict):
            return [], "Format JSON pip-audit tidak valid (entri dependency bukan objek)."
        name = dep.get("name")
        version = dep.get("version")
        vulns = dep.get("vulns")
        if vulns is None:
            continue
        if not isinstance(vulns, list):
            return [], "Format JSON pip-audit tidak valid ('vulns' bukan list)."
        for vuln in vulns:
            if not isinstance(vuln, dict):
                return [], "Format JSON pip-audit tidak valid (entri vuln bukan objek)."
            found.append(
                {
                    "name": str(name or ""),
                    "version": str(version or ""),
                    "id": str(vuln.get("id") or ""),
                    "aliases": [str(a) for a in (vuln.get("aliases") or [])],
                    "fix_versions": [str(f) for f in (vuln.get("fix_versions") or [])],
                }
            )
    return found, None


def _is_exact_allowed_vuln(item: dict[str, Any]) -> bool:
    if _normalize_pkg(item["name"]) != ALLOWED_PACKAGE:
        return False
    if item["version"] != ALLOWED_VERSION:
        return False
    if item["fix_versions"]:
        # Once a patched release appears in fix_versions, fail so maintainers upgrade promptly.
        return False
    vuln_id = item["id"]
    aliases = set(item["aliases"])
    if vuln_id == ALLOWED_CVE:
        return not (aliases - {ALLOWED_GHSA, ALLOWED_CVE})
    if vuln_id == ALLOWED_GHSA and ALLOWED_CVE in aliases:
        return not (aliases - {ALLOWED_GHSA, ALLOWED_CVE})
    return False


def evaluate_policy(
    *,
    returncode: int,
    raw_stdout: str,
    today: dt.date | None = None,
    pillow_dependents: set[str] | None = None,
    src_hits: list[str] | None = None,
    reportlab_hits: list[str] | None = None,
) -> tuple[int, str, str]:
    """Evaluate pip-audit JSON output against ANTXS's transparent temporary exception policy.

    Returns (exit_code, status_label, explanation).
    """
    current_date = today if today is not None else dt.datetime.now(dt.UTC).date()
    if returncode not in {0, 1}:
        return 1, "FAIL", f"pip-audit gagal dijalankan (exit code {returncode})."
    try:
        payload = json.loads(raw_stdout)
    except json.JSONDecodeError as exc:
        return 1, "FAIL", f"Output JSON pip-audit tidak valid: {exc}"

    vulns, schema_err = _extract_vulns(payload)
    if schema_err is not None:
        return 1, "FAIL", schema_err

    if vulns and returncode != 1:
        return (
            1,
            "FAIL",
            "Output memuat kerentanan tetapi exit code pip-audit bukan 1.",
        )

    if returncode == 1 and not vulns:
        return 1, "FAIL", "pip-audit keluar dengan kode 1 tanpa entri kerentanan yang terurai."

    if not vulns:
        return 0, "PASS", "pip-audit tidak melaporkan kerentanan pada dependensi teraudit."

    if len(vulns) != 1:
        summary = ", ".join(f"{v['name']}=={v['version']}:{v['id']}" for v in vulns)
        return (
            1,
            "FAIL",
            f"Ditemukan {len(vulns)} kerentanan ({summary}); exception sementara hanya mengizinkan tepat 1 temuan.",
        )

    item = vulns[0]
    if not _is_exact_allowed_vuln(item):
        return (
            1,
            "FAIL",
            "Kerentanan tidak cocok dengan exception sementara "
            f"({item['name']}=={item['version']}, id={item['id']}, "
            f"fix_versions={item['fix_versions']}).",
        )

    if current_date > EXPIRY_DATE:
        return (
            1,
            "FAIL",
            f"Exception sementara {ALLOWED_CVE} telah kedaluwarsa pada {EXPIRY_DATE.isoformat()} "
            f"(tanggal saat ini: {current_date.isoformat()}). Tinjau ulang dan cabut exception.",
        )

    actual_src_hits = src_hits if src_hits is not None else []
    if actual_src_hits:
        return (
            1,
            "FAIL",
            f"Jalur terlarang PIL/ImageMath terdeteksi di source ANTXS: {actual_src_hits[0]}",
        )

    actual_rl_hits = reportlab_hits if reportlab_hits is not None else []
    if actual_rl_hits:
        return (
            1,
            "FAIL",
            f"Jalur terlarang ImageMath terdeteksi di reportlab: {actual_rl_hits[0]}",
        )

    actual_deps = pillow_dependents if pillow_dependents is not None else set()
    if actual_deps != ALLOWED_PARENTS:
        return (
            1,
            "FAIL",
            "Grafik dependensi pillow berubah; parent terdeteksi="
            f"{sorted(actual_deps)}, diharapkan={sorted(ALLOWED_PARENTS)}.",
        )

    return (
        0,
        "PASS WITH TEMPORARY RISK EXCEPTION",
        f"Tepat 1 temuan cocok dengan exception sementara yang belum kedaluwarsa: "
        f"{ALLOWED_PACKAGE}=={ALLOWED_VERSION} {ALLOWED_CVE} ({ALLOWED_GHSA}), "
        f"parent={sorted(ALLOWED_PARENTS)}, berlaku hingga {EXPIRY_DATE.isoformat()} UTC. "
        "Status ini BUKAN vulnerability-free.",
    )


def _write_github_summary(status: str, explanation: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    try:
        with pathlib.Path(summary_path).open("a", encoding="utf-8") as fh:
            fh.write(f"### pip-audit Policy: {status}\n\n{explanation}\n")
    except OSError:
        pass


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    cmd = [sys.executable, "-m", "pip_audit", "--format=json"]
    try:
        # Fixed argument list targeting the current interpreter's pip-audit module.
        proc = subprocess.run(  # nosec B603
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        msg = f"Gagal menjalankan pip-audit: {exc}"
        print(f"pip-audit policy: FAIL — {msg}", file=sys.stderr)
        _write_github_summary("FAIL", msg)
        return 1

    # Always display original pip-audit output verbatim for full transparency.
    if proc.stdout:
        print("=== Raw pip-audit JSON ===")
        print(proc.stdout.rstrip())
    if proc.stderr:
        print("=== Raw pip-audit stderr ===", file=sys.stderr)
        print(proc.stderr.rstrip(), file=sys.stderr)

    exit_code, status, explanation = evaluate_policy(
        returncode=proc.returncode,
        raw_stdout=proc.stdout,
        pillow_dependents=find_pillow_dependents(),
        src_hits=scan_source_for_imagemath(repo_root / "src" / "antxs"),
        reportlab_hits=scan_reportlab_for_imagemath(),
    )
    print(f"pip-audit policy: {status}")
    print(explanation)
    _write_github_summary(status, explanation)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
