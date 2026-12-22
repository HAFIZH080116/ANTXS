# Sertifikasi Rilis Lokal — ANTXS v1.0.1 (Evaluasi Target v1.0.2)

- **Tanggal Evaluasi:** 2026-12-22
- **Keputusan Versi (Section 22):** **Tetap `v1.0.1` — build rilis `v1.0.2` TIDAK dibuat.**
  - **Alasan Teknis:** Seluruh pemeriksaan kode, keamanan, regresi (`55 passed in 22.36s`), `pylint --errors-only` (`0 error`), installer/uninstaller, database backup/integrity, dan checksum artefak pada `v1.0.1` lulus tanpa ditemukan defect baru yang membenarkan perubahan kode, konfigurasi, dependensi, atau packaging. Sesuai kebijakan manajemen versi, menaikkan nomor versi hanya karena verifikasi selesai akan menciptakan rilis yang menyesatkan.

## Preservasi Baseline & Artefak
- `backups/antxs-v1.0.0-baseline-src.tar.gz` (`0600`): utuh.
- `backups/antxs-v1.0.1-baseline-src.tar.gz` (`0600`, SHA-256 `6688ccf2c13cac653b586153e7052542369db05d6235c11fdfce9531b53091a6`): baru dibuat & utuh.
- `release-artifacts/` (v1.0.0): seluruh 5 berkas lolos `sha256sum -c SHA256SUMS` (`OK`). Artefak disimpan di workspace lokal dan tidak disertakan dalam source repository GitHub.
- `release-artifacts/v1.0.1/` (v1.0.1): seluruh 5 berkas (`wheel`, `tar.gz`, `.deb`, SBOM CycloneDX 1.5, `RELEASE_NOTES.md`) lolos `sha256sum -c SHA256SUMS` (`OK`), berisi 5 aset dashboard, bebas `.env`/kunci/DB/`backups/`. Artefak disimpan di workspace lokal dan tidak disertakan dalam source repository GitHub.

## Uji Installer & Uninstaller
- `ANTXS_VENV_DIR=/tmp/antxs-v102-inst bash scripts/install.sh`: berhasil memasang `ANTXS v1.0.1` dengan `INSTALL_PERMS_CLEAN` (`0` berkas `/0022`).
- `ANTXS_VENV_DIR=/tmp/antxs-v102-inst bash scripts/uninstall.sh`: menghapus venv sementara tanpa menyentuh Python sistem dan mempertahankan `data/antxs.db` (`DATA_PRESERVED_OK`).

## Daftar Periksa Akhir (Jujur)
- [x] Baseline v1.0.0 & v1.0.1 terjaga.
- [x] Isolasi Python diinvestigasi (`.venv` memakai `system-site-packages`, `0` konflik ANTXS; isolasi penuh offline `BLOCKED` tanpa wheel lokal).
- [x] Audit izin filesystem bersih (`WORLD_WRITABLE_TOTAL=0` setelah perbaikan `__pycache__`).
- [x] `pylint --errors-only`: **PASSED** (`0` error).
- [x] `pytest -v`: **PASSED** (`55 passed in 22.36s`).
- [x] Subprocess, Scope, Redaction, Privacy, Dashboard, Database, Backup, Update Manager, 5 Engine, dan 4 Format Laporan: **PASSED**.
- [x] Installer, Uninstaller, Data Preservation, SBOM, dan `SHA256SUMS`: **PASSED**.
- [x] Tidak ada upload/publikasi eksternal atau instalasi root tanpa izin.
- [ ] `ruff`, `mypy`, `bandit`, `semgrep`, `pip-audit`: **BLOCKED / NOT RUN** (belum terpasang offline).
- [ ] `nmap` native & `nuclei` template scan & `lynis` host audit penuh: **BLOCKED / NOT TESTED** (pembatasan sandbox & template belum tersedia lokal).

## Pernyataan Integritas
Sertifikasi ini tidak menyatakan bahwa ANTXS bebas dari seluruh kemungkinan kerentanan. Sertifikasi ini mendokumentasikan bukti terukur dan jujur atas kontrol keamanan, fungsi inti, serta keterbatasan yang terverifikasi pada tanggal **2026-12-22**.
