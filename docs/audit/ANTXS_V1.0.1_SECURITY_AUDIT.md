# Audit Keamanan ANTXS v1.0.1

- **Tanggal Asesmen:** 2026-12-22
- **Tujuan:** Audit keamanan menyeluruh kode sumber ANTXS dan hardening menuju rilis lokal v1.0.1.
- **Ruang Lingkup:** `subprocess_runner.py`, `scope.py`, `privacy.py`, `redaction.py`, `logging_setup.py`, `permissions.py`, `dashboard/server.py`, `database/manager.py`, `updates/manager.py`, `updates/package_map.py`, `core/version_utils.py`, serta skrip build/install.
- **Metode:** Inspeksi manual baris demi baris, uji keamanan & regresi otomatis (`pytest`), analisis statis (`pylint --errors-only`), dan audit izin filesystem.

## Temuan & Perbaikan

| ID | Tingkat | Modul | Temuan | Remediasi v1.0.1 |
|---|---|---|---|---|
| SEC-01 | HIGH | Workspace / `scripts/` | `umask 0000` pada sandbox menyebabkan 1.181 berkas/direktori (`.venv`, `build`, `.pytest_cache`, `src/antxs.egg-info`, `release-artifacts`) bersifat group/world-writable (`0777`/`0666`). | Menambahkan `umask 0022` di `install.sh` & `build_release.sh`, serta menjalankan `chmod go-w` pada seluruh berkas non-symlink (tersisa `0`). |
| SEC-02 | HIGH | `security/scope.py` | IPv4-mapped IPv6 (`::ffff:169.254.169.254`, `::ffff:127.0.0.1`) tidak terdeteksi oleh `METADATA_IPS` / `_is_internal_ip()`. | Menambahkan `_unwrap_ip()` untuk mengonversi `ipv4_mapped` sebelum cek metadata/internal. |
| SEC-03 | HIGH | `security/scope.py` | Pencocokan awalan `allowed_urls` mengizinkan `https://example.com.evil.org` ketika `https://example.com` diizinkan. | Mengganti dengan `_url_matches_allowed_prefix()` yang memeriksa scheme, host, port, dan batas path. |
| SEC-04 | HIGH | `core/subprocess_runner.py` | Pembatasan `max_output_bytes` dilakukan setelah `proc.communicate()` (potensi penggunaan RAM tak terbatas). | Mengganti dengan reader thread streaming terbatas (`_read_stream_capped`) + validasi `timeout > 0` dan `cwd`. |
| SEC-05 | HIGH | `database/manager.py` | File sidecar SQLite (`-wal`, `-shm`) dapat mewarisi izin longgar saat dibuat di `umask` permisif. | Menambahkan `secure_sqlite_files()` (`0600`), `check_integrity()`, dan `backup_to()`. |
| SEC-06 | MEDIUM | `security/redaction.py` | Header multi-cookie (`Cookie: a=1; b=2`) hanya menyamarkan cookie pertama; pola Google API key & header PEM satu baris belum tercakup. | Memperketat regex `Cookie:`, menambah `AIza[0-9A-Za-z_-]{35,45}`, dan redaksi header PEM terpotong. |
| SEC-07 | MEDIUM | `dashboard/server.py` | Parsing `Host` gagal pada IPv6 `[::1]:8765`, `Host` kosong diterima, dan parsing `Origin` belum menolak `null` / userinfo (`http://127.0.0.1@evil.com`). | Memakai `urllib.parse.urlparse`, menolak `Host` kosong, `Origin: null`, dan userinfo; menambahkan CSP ketat khusus rute `/reports/*/html`. |
| SEC-08 | MEDIUM | `core/logging_setup.py` | File log hasil rotasi dapat memiliki izin longgar di bawah `umask` permisif. | Menambahkan `_PrivateRotatingFileHandler` yang memaksa `0600` saat `emit()` dan `doRollover()`. |
| SEC-09 | LOW | `security/scope.py` | Karakter non-ASCII/homograph belum ditolak pada target jaringan, dan `is_redirect_in_scope()` belum memeriksa DNS rebinding ke metadata. | Menolak target jaringan non-ASCII dan menambahkan `resolve_dns=True` dari `web_passive.py` untuk target non-internal. |
| SEC-10 | LOW | `scripts/build_release.sh` | `rm -rf release-artifacts` berisiko menimpa artefak rilis v1.0.0. | Mengubah output ke `release-artifacts/v$VERSION/` dan menolak overwrite tanpa `ANTXS_ALLOW_REBUILD=1`. |

## Perintah Pengujian & Status
- `find .venv build .pytest_cache src/antxs.egg-info release-artifacts -perm /0022 ! -type l`: `0` berkas tersisa.
- `grep -rnE "zipfile|tarfile|extractall|pickle|eval\(|exec\(" src/antxs/`: tidak ada pemanggilan berbahaya di kode produksi.
- `pytest -v`: **55 passed in 21.91s**.
- `pylint --errors-only src/antxs/`: **0 error** (exit code 0).
- `ruff`, `mypy`, `pip-audit`, `bandit`, `semgrep`: **NOT RUN / BLOCKED** (alat tidak terpasang di lingkungan offline).

## Keterbatasan
- Audit ini tidak menggantikan uji penetrasi manual pihak ketiga di lingkungan staging produksi.
