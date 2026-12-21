# Audit Dependensi ANTXS v1.0.1

- **Tanggal Asesmen:** 2026-12-22
- **Tujuan:** Memverifikasi inventaris dependensi langsung/transitif, kompatibilitas Python 3.14.10, serta pemetaan paket Debian.
- **File Diperiksa:** `pyproject.toml`, `packaging/debian/control.template`, output `dpkg -l`, `pip show antxs`, dan `pip check`.

## Dependensi Runtime Terverifikasi (Kali 2026.3 / Python 3.14.10)

| Paket Python | Versi | Paket Debian | Status |
|---|---|---|---|
| `typer` | `0.20.0` | `python3-typer 0.20.0-2` | OK |
| `rich` | `15.0.0` | `python3-rich 15.0.0-2` | OK |
| `pydantic` | `2.14.1` | `python3-pydantic 2.14.1-1` | OK |
| `PyYAML` | `6.0.3` | `python3-yaml 6.0.3-1+b2` | OK |
| `httpx` | `0.28.1` | `python3-httpx 0.28.1-2` | OK |
| `cryptography` | `49.0.0` | `python3-cryptography 49.0.0-2` | OK |
| `fastapi` (opsional) | `0.143.3` | `python3-fastapi 0.143.3-1` | OK |
| `uvicorn` (opsional) | `0.53.0` | `python3-uvicorn 0.53.0-1` | OK |
| `jinja2` (opsional) | `3.1.6` | `python3-jinja2 3.1.6-4` | OK |
| `reportlab` (opsional) | `5.1.0` | `python3-reportlab 5.1.0-1` | OK |

## Hasil Alat Audit
- `python -m pip check`: `0` konflik pada dependensi langsung/transitif ANTXS (`254` baris konflik milik paket sistem Kali di luar ANTXS).
- `pip-audit`: **BLOCKED / NOT RUN** (binary tidak terpasang dan lingkungan offline).
- `ruff`: **BLOCKED / NOT RUN** (tidak terpasang).
- `mypy`: **BLOCKED / NOT RUN** (tidak terpasang).
- `pylint --errors-only src/antxs/`: **0 error** (exit code 0).
- **SBOM v1.0.1:** diperluas mencakup 31 pustaka langsung dan transitif (`CycloneDX 1.5`) di `release-artifacts/v1.0.1/antxs-1.0.1-sbom.cdx.json`.

## Keterbatasan
- Pemindaian CVE otomatis pada dependensi Python (`pip-audit`) belum dapat dijalankan secara offline.
