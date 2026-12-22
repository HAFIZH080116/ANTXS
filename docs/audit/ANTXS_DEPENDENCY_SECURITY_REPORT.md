# Laporan Keamanan Dependensi & Isolasi Lingkungan — ANTXS v1.0.1 (Evaluasi v1.0.2)

- **Tanggal Asesmen:** 2026-12-22
- **Tujuan:** Mengevaluasi isolasi `.venv`, memisahkan dependensi ANTXS dari paket Kali global, dan mendokumentasikan status audit CVE dependensi.
- **Ruang Lingkup:** `.venv/pyvenv.cfg`, `pyproject.toml`, `pip list --local`, `pip show antxs`, `pip check`, `/usr/share/python-wheels`, dan uji isolasi `/tmp/antxs-v102-isolated`.

## 1. Status Lingkungan `.venv/` Saat Ini
- `include-system-site-packages = true` (Python `3.14.10`, `sys.prefix=$PROJECT_ROOT/.venv`, `sys.base_prefix=/usr`).
- `pip list --local`: `antxs 1.0.1` (editable) dan `pip 26.2.2`.
- `pip show antxs`: `Requires: cryptography, httpx, pydantic, PyYAML, rich, typer`.
- `pip check`: **0 konflik** pada 32 dependensi langsung/transitif ANTXS (254 baris error berasal dari paket Kali global di luar ANTXS).

## 2. Uji Isolasi Ketat (`/tmp/antxs-v102-isolated`)
- Perintah: `python3 -m venv /tmp/antxs-v102-isolated` (tanpa `--system-site-packages`) lalu `pip install --no-index --find-links=/usr/share/python-wheels --no-build-isolation --no-deps release-artifacts/v1.0.1/antxs-1.0.1-py3-none-any.whl`.
- Hasil instalasi wheel: **PASSED** (`Successfully installed antxs-1.0.1`).
- Hasil `pip check` pada venv kosong: melaporkan tepat 6 dependensi inti belum tersedia (`cryptography`, `httpx`, `pydantic`, `pyyaml`, `rich`, `typer`).
- Wheel cache lokal `/usr/share/python-wheels` hanya memuat `setuptools-84.2.0-py3-none-any.whl` dan `pip-26.2.2-py3-none-any.whl`; `~/.cache/pip` hanya memuat `http-v2`.
- **Kesimpulan isolasi penuh offline:** **BLOCKED** — membutuhkan penyediaan wheel runtime lokal (`ANTXS_WHEEL_DIR`) atau persetujuan pengguna untuk mengunduh dependensi resmi.

## 3. Audit Kerentanan Dependensi (`pip-audit`)
- `pip-audit`: **BLOCKED / NOT RUN** (binary tidak tersedia, `python3-pip-audit` tidak ditemukan pada cache APT lokal, dan lingkungan offline tanpa akses basis data advisory).
- Catatan penting: hasil `pip check` hanya memvalidasi kecocokan requirement antar paket, **bukan** bebas CVE.

## 4. Bukti Inventaris SBOM
- SBOM CycloneDX 1.5 lokal tersedia pada `release-artifacts/v1.0.1/antxs-1.0.1-sbom.cdx.json` (31 komponen langsung dan transitif). Artefak ini disimpan di workspace lokal dan tidak disertakan dalam source repository GitHub.
