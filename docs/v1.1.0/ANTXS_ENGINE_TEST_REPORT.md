# Laporan Pengujian Engine & Analisis Statis ANTXS v1.1.0

Tanggal: 2026-12-22
Lingkungan: Kali GNU/Linux Rolling 2026.3, Python 3.14.10, SQLite 3.53.4

## 1. Pengujian Otomatis (`pytest`)
- Baseline v1.0.2: `59 passed`
- Penambahan v1.1.0:
  - `tests/unit/test_v110_engines.py` (10 pengujian unit untuk Cookie, Session, Auth, Access Control, XSS statis/pasif/marker aman berizin, Injection statis/pasif, Request Security CSRF/CORS/CSP/HSTS/Cache, SSRF statis & policy helper, API & Code diperluas, Korelasi & Risiko)
  - `tests/integration/test_v110_integration.py` (4 pengujian integrasi untuk migrasi SQLite v1→v2, gate otorisasi `ADVANCED`, berbagi satu `HttpSnapshot` + korelasi + laporan HTML/SARIF, serta `/api/compare` + verifikasi bebas `innerHTML`)
- Hasil akhir: **73 passed in 35.21s** (`rc=0`), tanpa regresi pada 59 uji sebelumnya.
- **Temuan bug nyata yang diperbaiki saat pengujian:**
  - Sebelum perbaikan, `finding_id` deterministik dari `fingerprint` menyebabkan `INSERT OR REPLACE` di SQLite menimpa baris temuan scan lama saat dua scan memindai target sama. Diperbaiki dengan memberi akhiran `scan_id[-6:]` pada `finding_id` di `ScanOrchestrator` sebelum korelasi sambil mempertahankan `fingerprint` deterministik untuk perbandingan riwayat.

## 2. Analisis Statis & Keamanan
| Alat | Perintah | Status | Hasil Aktual |
|---|---|---|---|
| Mypy | `mypy src/antxs/` | **PASSED** | `Success: no issues found in 82 source files` (`rc=0`) |
| Pylint (errors) | `pylint --errors-only src/antxs/` | **PASSED** | `0 errors` (`rc=0`) |
| Pylint (warnings) | `pylint --disable=C,R src/antxs/` | **PASSED (4 warning lama)** | `9.99/10` — 4 `W0718` isolasi adapter di `adapters/base.py` |
| Bandit | `bandit -r src/antxs/` | **PASSED** | `No issues identified` (`12.908` LOC, 2 `# nosec` sempit di `subprocess_runner.py`, `rc=0`) |
| Ruff Format | `ruff format --check src/ tests/` | **PASSED** | Seluruh 96 file terformat rapi |
| Ruff Lint | `ruff check src/ tests/` | **PARTIAL** | `0` error non-`E501` (`ruff check --ignore=E501 src/ tests/` → `All checks passed!`); sisa `398` `E501` (panjang baris > 100 pada teks pesan/deskripsi) terdokumentasi jujur |
| Semgrep | `command -v semgrep` | **BLOCKED / NOT RUN** | Tidak terpasang di lingkungan offline |
| pip-audit | `command -v pip-audit` | **BLOCKED / NOT RUN** | Tidak terpasang di lingkungan offline |

## 3. Catatan
Hasil ini tidak mengklaim ketiadaan seluruh kerentanan atau cakupan penuh OWASP. Pengujian dinamis terhadap target nyata harus selalu didahului izin eksplisit.

## 4. Validasi Tambahan Kualitas Deteksi TLS (Pasca-Laporan Awal)
Setelah laporan pengujian awal v1.1.0 (`73 passed in 35.21s`), dilakukan perbaikan kualitas deteksi TLS pada `src/antxs/adapters/network/tls_tools.py` dan `src/antxs/engines/tls_engine.py` beserta 5 pengujian tambahan:
- `tests/unit/test_adapters.py` (+2 tes): matriks protokol & cipher SSLScan (TLS 1.0/1.1/1.2/1.3, enabled/disabled, metadata tanpa XML mentah) dan interpretasi `(id, finding)` serta pengabaian `WARN`/`FATAL` pada `testssl.sh`.
- `tests/unit/test_tls_engine.py` (+3 tes baru): kategori `tls`, `detection_method` (`tls_socket_handshake` vs `x509_certificate_inspection`), `raw_metadata` aman, dan disclaimer bahwa handshake tidak mengenumerasi seluruh versi TLS server.
- Verifikasi ulang keseluruhan suite pascaperubahan TLS mencapai **78 passed** (`rc=0`; `73` hasil awal + `5` tes tambahan TLS). Catatan historis pengujian awal v1.1.0 tetap dipertahankan sebagai `73 passed`.
