# Validasi Rilis Lokal ANTXS v1.0.1

- **Tanggal Validasi:** 2026-12-22
- **Target Artefak:** `release-artifacts/v1.0.1/` (seluruh artefak **v1.0.0** di `release-artifacts/` tetap dipertahankan utuh).
- **Backup Baseline v1.0.0:** `backups/antxs-v1.0.0-baseline-src.tar.gz` (`0600`).

## Checklist Kesiapan Rilis v1.0.1

- [x] Baseline v1.0.0 dan artefak `release-artifacts/antxs-1.0.0*` tetap utuh (`sha256sum -c` OK).
- [x] Konsistensi versi `1.0.1` pada `pyproject.toml`, `src/antxs/__init__.py`, dan `BUILTIN_ENGINES` (via `__version__`).
- [x] Perbaikan `umask 0022` di `scripts/install.sh` dan `scripts/build_release.sh`.
- [x] Audit izin workspace selesai (`0` berkas non-symlink group/world-writable di `.venv`, `build`, `.pytest_cache`, `src/antxs.egg-info`, `release-artifacts`).
- [x] `release-artifacts/v1.0.1/` memuat wheel, source tarball, `.deb`, SBOM CycloneDX 1.5 (31 dependensi langsung+transitif), `RELEASE_NOTES.md`, dan `SHA256SUMS`.
- [x] Aset dashboard (`templates/index.html`, `static/app.js`, `static/style.css`) terverifikasi berada di dalam wheel dan paket `.deb`.
- [x] Instalasi & uninstall terisolasi diuji tanpa memodifikasi paket Python sistem atau menghapus `data/`/`reports/`.
- [x] Tidak ada publikasi atau upload eksternal.
- [ ] `ruff`, `mypy`, `pip-audit`: **BLOCKED / NOT RUN** (tidak terpasang offline).
- [ ] `nmap` native & `nuclei` template scan: **BLOCKED / NOT TESTED** (sandbox restriction & template belum ada lokal).
- [ ] Venv terisolasi penuh tanpa `--system-site-packages`: **BLOCKED** offline tanpa wheel cache lokal.

## Catatan Verifikasi
Jalankan `cd release-artifacts/v1.0.1 && sha256sum -c SHA256SUMS` untuk memverifikasi integritas seluruh berkas rilis v1.0.1. Instalasi paket `.deb` (`sudo dpkg -i release-artifacts/v1.0.1/antxs_1.0.1_all.deb`) **tidak dijalankan otomatis** karena memerlukan hak akses root dan persetujuan eksplisit pengguna.
