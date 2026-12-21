# Audit Isolasi Lingkungan Python ANTXS v1.0.1

- **Tanggal Asesmen:** 2026-12-22
- **Tujuan:** Menyelidiki isolasi `.venv`, penyebab peringatan `pip check`, serta kompatibilitas Python 3.14.
- **Ruang Lingkup:** `.venv/pyvenv.cfg`, `sys.prefix`, `sys.base_prefix`, `sys.path`, `pip list --local`, `pip show antxs`, `pip check`, dan uji venv terisolasi `/tmp/antxs-strict-iso`.

## Perintah & Temuan Aktual
1. **Konfigurasi `.venv/pyvenv.cfg`:**
   - `include-system-site-packages = true`
   - `version = 3.14.10`
   - `command = /usr/bin/python3 -m venv --system-site-packages /home/kali/DEVELOPER/ANTXS/.venv`
2. **`pip list --local`:** hanya memuat `antxs 1.0.0` (sebelum bump v1.0.1, editable) dan `pip 26.2.2`. Seluruh dependensi runtime (`typer`, `rich`, `pydantic`, `PyYAML`, `httpx`, `cryptography`, `fastapi`, `uvicorn`, `jinja2`, `reportlab`) berasal dari `/usr/lib/python3/dist-packages` milik Kali Linux.
3. **`pip check`:** mengembalikan `rc=1` dengan **254 baris** ketidaksesuaian, namun grep terhadap seluruh **32 dependensi langsung dan transitif ANTXS** menghasilkan **`ZERO_ANTXS_DEP_CONFLICTS_IN_PIP_CHECK`**. Seluruh 254 baris berasal dari paket Kali eksternal (`kombu`, `faraday-*`, `dfvfs`, `sploitscan`, `openai`, `bloodhound`, `pacu`, dll.).
4. **Uji Venv Terisolasi Penuh (`/tmp/antxs-strict-iso` tanpa `--system-site-packages`):**
   - `pip install --no-deps --no-build-isolation -e .` gagal dengan `BackendUnavailable: Cannot import 'setuptools.build_meta'` karena `~/.cache/pip` tidak memiliki wheel lokal (`http-v2` saja) dan instalasi offline tidak memiliki `setuptools` maupun wheel dependensi di dalam venv baru.
5. **Tindakan v1.0.1:**
   - `.venv/` yang bekerja **tidak dihapus atau ditimpa**.
   - `scripts/install.sh` kini mendukung mode `--isolated` dengan `ANTXS_WHEEL_DIR=<path-wheel-lokal>` ketika pengguna menyediakan wheel offline terverifikasi.
   - Python sistem tidak dimodifikasi; tidak ada paket yang diunduh dari internet.

## Status & Keterbatasan
- Isolasi penuh berbasis wheel lokal: **BLOCKED (offline tanpa wheel cache)** — membutuhkan persetujuan pengguna untuk mengunduh/menyediakan wheel `setuptools`, `wheel`, dan dependensi runtime ANTXS secara lokal.
- Isolasi terhadap konflik paket Kali untuk runtime ANTXS: **TERVERIFIKASI** (seluruh impor dan dependensi langsung/transitif ANTXS bebas konflik).
