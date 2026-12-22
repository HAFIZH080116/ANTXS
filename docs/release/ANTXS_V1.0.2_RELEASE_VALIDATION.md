# Laporan Validasi Rilis Lokal — ANTXS v1.0.2

## 1. Ringkasan Rilis
- **Nama Proyek:** ANTXS (*Unified Cyber Security Assessment Platform*)
- **Versi Sebelumnya:** `1.0.1`
- **Versi Target / Dirilis Lokal:** **`1.0.2`** (*Security Remediation Release*)
- **Tanggal Build & Validasi:** 2026-12-22
- **Platform:** Kali GNU/Linux Rolling (`2026.3`, Kernel `7.2.15+kali-amd64`, `x86_64`), Python `3.14.10`, SQLite `3.53.4`
- **Lokasi Artefak:** `release-artifacts/v1.0.2/` (disimpan di workspace lokal dan tidak disertakan dalam source repository GitHub; artefak lokal `v1.0.0` dan `v1.0.1` dipertahankan utuh).

## 2. Metadata Versi (Tersinkronisasi)
- `src/antxs/__init__.py` → `__version__ = "1.0.2"`
- `pyproject.toml` → `version = "1.0.2"`
- `src/antxs/dashboard/templates/index.html` → badge default `v1.0.2`
- `antxs version` → `ANTXS v1.0.2`
- `pip show antxs` → `Version: 1.0.2`, `Requires: cryptography, defusedxml, httpx, pydantic, PyYAML, rich, typer`
- Wheel `METADATA` → `Version: 1.0.2`, `Requires-Dist: defusedxml>=0.7.1`
- Debian `control` → `Package: antxs`, `Version: 1.0.2`, `Architecture: all`

## 3. Checksum Backup Pra-Build
- `backups/antxs-v1.0.1-post-remediation-src.tar.gz` (`0600`, `147678` byte):
  `2d11880f0664c230f51986d84e8a26ae2d163f676b552b196bfe3228cfafb489`
- Backup terdahulu tetap utuh (`antxs-v1.0.0-baseline-src.tar.gz`, `antxs-v1.0.1-baseline-src.tar.gz`, `antxs-v1.0.1-pre-remediation-src.tar.gz`).

## 4. Perubahan Sejak v1.0.1
- Mengganti `xml.etree.ElementTree` dengan `defusedxml.ElementTree` (`forbid_dtd=True`, `forbid_entities=True`, `forbid_external=True`, batas ukuran `MAX_XML_BYTES = 5 MiB`) pada `adapters/recon/nmap.py` dan `adapters/network/tls_tools.py`.
- Memperbaiki 2 error tipe Mypy (`security/scope.py`, `engines/api_engine.py`).
- Meninjau & mendokumentasikan `# nosec B404` / `# nosec B603` secara sempit pada `core/subprocess_runner.py`.
- Pembersihan peringatan Pylint (`W0707` `from exc`, hapus `W0706` redundan, persempit `W0718` pada `dns_engine.py` & `package_map.py`).
- Pemformatan `ruff format` pada 84 berkas Python, migrasi `StrEnum`/`datetime.UTC`, pengurutan impor, dan penggabungan `with`.
- Penambahan 4 uji regresi baru pada `tests/security/test_static_remediation.py`.
- Pembaruan SBOM CycloneDX 1.5 mencakup `defusedxml` serta pemisahan `scope: required` vs `optional`.

## 5. Perubahan Dependensi
- **Ditambahkan:** `defusedxml>=0.7.1` pada `pyproject.toml` dan `python3-defusedxml` pada `packaging/debian/control.template`.
- **Terpasang lokal di Kali:** `defusedxml 0.7.1` (`python3-defusedxml 0.7.1-3`). Tidak ada unduhan atau upgrade paket Kali lain.

## 6. Hasil Analisis Statis (Aktual)
| Alat | Hasil | Exit Code |
|---|---|---|
| `ruff format --check src/ tests/` | `84 files already formatted` | `0` |
| `ruff check src/ tests/` | `235` peringatan (`E501` saja — **0** temuan non-`E501`) | `1` |
| `mypy src/antxs/` | `Success: no issues found in 72 source files` | `0` |
| `pylint --errors-only src/antxs/` | `0` error | `0` |
| `pylint --disable=C,R src/antxs/` | `4` warning (`9.99/10`, batas isolasi adapter `adapters/base.py`) | `4` |
| `bandit -r src/antxs/` | `No issues identified.` (`9483` LOC, `2` `# nosec` sempit `B404`/`B603`) | `0` |
| `semgrep` | Tidak terpasang di lingkungan offline | **BLOCKED / NOT RUN** |
| `pip-audit` | Tidak terpasang di lingkungan offline | **BLOCKED / NOT RUN** |

## 7. Hasil Pengujian
- `pytest -v`: **`59 passed in 25.54s`** (exit code `0`; naik dari 55 baseline dengan 4 uji regresi XML/typing baru).

## 8. Artefak Build (`release-artifacts/v1.0.2/`)
| Berkas | Ukuran | Izin | SHA-256 |
|---|---|---|---|
| `antxs_1.0.2_all.deb` | `85316` B | `0644` | `99c8df706633be24d04d19f9b3dafbab66d9b85b83e523d0b2fc0cad1c2d83d3` |
| `antxs-1.0.2-py3-none-any.whl` | `138721` B | `0644` | `f72533d035210075e1859f60bb536df89e812a6f52683386a82b4a12e5e2f408` |
| `antxs-1.0.2-sbom.cdx.json` | `9556` B | `0644` | `5fc48faf0ccb4c48d5c404db9e136498c9f7f18e4c4f787783850ab5775858b3` |
| `antxs-1.0.2.tar.gz` | `151292` B | `0644` | `eef7dd3778e14abd5c94e13647c6985377758c5d1cf481e2d7fd7472aafa683d` |
| `RELEASE_NOTES.md` | `485` B | `0644` | `de338818ff648188f2608db35e4a37508c033ea7b5d975c3145cfb4b024f823c` |
| `SHA256SUMS` | `441` B | `0644` | *(checksum list; tidak mencantumkan dirinya sendiri)* |

- `find release-artifacts/v1.0.2 -perm /0022` → **`0`** berkas group/world-writable.

## 9. Validasi SBOM
- Format: **CycloneDX `1.5`** JSON valid (`metadata.component.version = "1.0.2"`).
- Total komponen: **`32`** (`24` `required` termasuk `defusedxml 0.7.1`, `8` `optional` untuk dashboard/PDF).
- Tidak memuat dev tools (`pytest`, `ruff`, `mypy`) maupun paket Kali yang tidak relevan.

## 10. Verifikasi SHA-256
- `release-artifacts/` (`v1.0.0`): seluruh 5 berkas **`OK`**.
- `release-artifacts/v1.0.1/` (`v1.0.1`): seluruh 5 berkas **`OK`**.
- `release-artifacts/v1.0.2/` (`v1.0.2`): seluruh 5 berkas **`OK`**.

## 11. Uji Instalasi & Smoke Test (`/tmp/antxs-v102-release-test/`)
- Instalasi wheel di venv uji (`--system-site-packages`, `--no-deps`): **PASSED**.
- `antxs version` → `ANTXS v1.0.2`.
- `antxs --help` → **PASSED**.
- `antxs doctor` → `5 bawaan | 18 siap | 1 dibatasi | 9 belum terpasang | 11 dikecualikan kebijakan`.
- Smoke scan offline `tests/fixtures/sample_openapi.json --offline --format html,json,sarif,pdf`: menghasilkan keempat format laporan dengan izin **`0600`** (`html` 8235 B, `json` 3892 B, `pdf` 3460 B, `sarif` 2591 B).
- Uninstall venv sementara via `scripts/uninstall.sh`: **PASSED**, `data/antxs.db` workspace tetap utuh (`WORKSPACE_DATA_INTACT=YES`).

## 12. Inspeksi Paket Debian & Keamanan Isi Arsip
- `dpkg-deb -I`: `Package: antxs`, `Version: 1.0.2`, `Architecture: all`, `Depends:` memuat `python3-defusedxml`.
- `dpkg-deb -c`: `/usr/bin/antxs` (`0755`) dan seluruh 5 aset dashboard ada.
- Wheel: 5 aset dashboard ada; `Version: 1.0.2`; `Requires-Dist: defusedxml>=0.7.1`.
- Source tarball (`124` entri): terverifikasi bebas `.env`, kunci privat, `.db`/SQLite, `backups/`, `data/`, `reports/`, `.venv/`, `.egg-info`, `__pycache__`, dan `.pytest_cache`.
- Paket `.deb` **tidak dipasang secara global** (memerlukan persetujuan eksplisit & akses `root`).

## 13. Keterbatasan yang Diketahui
- `ruff check` masih memiliki `235` peringatan `E501` (panjang baris > 100 pada teks pesan/deskripsi bahasa Indonesia).
- `pylint --disable=C,R` masih memiliki `4` warning `W0718` pada batas isolasi adapter eksternal yang disengaja di `adapters/base.py`.
- `semgrep` dan `pip-audit` belum dijalankan (tidak terpasang offline).
- `nmap` native masih dibatasi sandbox (`/usr/lib/nmap/nmap: Operation not permitted`), dan direktori template Nuclei belum tersedia lokal.
- Uji instalasi venv offline tanpa `--system-site-packages` tetap terblokir oleh tidak adanya wheel cache runtime lokal.

## 14. Catatan Keamanan & Privasi
- Seluruh artefak rilis dibuat dan disimpan secara lokal; **tidak ada upload, publikasi, atau telemetri**.
- Rilis ini tidak mengklaim ANTXS bebas seluruh kerentanan.
- Aturan privasi tingkat proyek tidak mengendalikan pemrosesan konteks model oleh penyedia cloud IDE.
