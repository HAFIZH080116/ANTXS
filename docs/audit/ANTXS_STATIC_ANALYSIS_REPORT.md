# Laporan Analisis Statis — ANTXS v1.0.1 (Evaluasi v1.0.2)

- **Tanggal Asesmen:** 2026-12-22
- **Tujuan:** Menjalankan pemeriksaan analisis statis dan keamanan kode sumber secara independen tanpa menekan peringatan secara membabi buta.
- **Ruang Lingkup:** `src/antxs/` dan `tests/`.
- **Metodologi:** Verifikasi keberadaan binary (`which`), pemeriksaan kandidat paket lokal offline (`apt-cache policy` read-only), serta eksekusi `pylint`.

## Status Tiap Alat

| Alat | Perintah | Ketersediaan / Kandidat APT | Exit Code | Status |
|---|---|---|---|---|
| `pylint` (errors-only) | `pylint --errors-only src/antxs/` | `/usr/bin/pylint` (terpasang) | `0` | **PASSED** |
| `pylint` (warnings) | `pylint --disable=C,R --score=no src/antxs/` | `/usr/bin/pylint` (terpasang) | `0` (dicatat) | **PASSED (12 peringatan non-blocking)** |
| `ruff` (lint) | `ruff check src/ tests/` | Tidak terpasang (`apt` candidate `0.16.10+ds-2`) | - | **BLOCKED / NOT RUN** |
| `ruff` (format) | `ruff format --check src/ tests/` | Tidak terpasang (`apt` candidate `0.16.10+ds-2`) | - | **BLOCKED / NOT RUN** |
| `mypy` | `mypy src/antxs/` | Tidak terpasang (`apt` candidate `2.4.1-1`) | - | **BLOCKED / NOT RUN** |
| `bandit` | `bandit -r src/antxs/` | Tidak terpasang (`apt` candidate `1.9.4-1`) | - | **BLOCKED / NOT RUN** |
| `semgrep` | `semgrep --config ... src/antxs/` | Tidak terpasang (tidak ada di cache APT lokal) | - | **BLOCKED / NOT RUN** |

## Rincian 12 Peringatan `pylint` (`--disable=C,R`)
- `src/antxs/engines/dns_engine.py:35` (`W0718`): catch `Exception` disengaja pada fallback query `dig`.
- `src/antxs/engines/web_passive.py:483` (`W0706`): re-raise eksplisit `ScanCancelledError` (redundan namun aman).
- `src/antxs/adapters/base.py:187, 287, 305, 324` (`W0718`): batas isolasi eksekusi adapter agar satu alat gagal tidak menjatuhkan seluruh pemindaian.
- `src/antxs/core/subprocess_runner.py:201` (`W0706`): re-raise eksplisit `ScanCancelledError`.
- `src/antxs/updates/package_map.py:303, 327, 354, 372` (`W0718`): fallback aman query `dpkg`/`dpkg-query`.
- `src/antxs/security/scope.py:251` (`W0707`): `raise ScopeError(...)` tanpa `from exc` (hygiene minor).

## Keterbatasan
- Tidak ada alat yang dipasang secara diam-diam. Untuk menuntaskan `ruff`, `mypy`, dan `bandit` pada Kali Linux native (dengan persetujuan pengguna): `sudo apt install ruff mypy bandit`.
