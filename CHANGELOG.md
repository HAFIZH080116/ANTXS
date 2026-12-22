# Changelog

Semua perubahan penting pada proyek ANTXS dicatat dalam berkas ini.

## [Unreleased]

### Hardening Keamanan Pra-Publikasi & CI (PR #2 — `2bf92f8`)
- **Transport HTTP Ter-pin DNS (`security/http_client.py`):** Menambahkan `resolve_host_bounded()` (`BoundedSemaphore(4)`, timeout eksplisit, polling pembatalan), `ScopePinnedNetworkBackend`, dan `ScopedHTTPTransport` berbasis API publik `httpcore.ConnectionPool` (tanpa mutasi `_pool._network_backend`). Memvalidasi seluruh hasil DNS sebelum koneksi, mempertahankan header `Host`/TLS SNI, mengabaikan proxy environment, menolak UNIX socket, menambahkan cek pembatalan pasca-DNS, serta memetakan `httpcore.UnsupportedProtocol` dan `httpcore.ProxyError` ke exception `httpx`.
- **Kompatibilitas Dependensi Transport:** Membatasi `httpx>=0.28.0,<0.29.0` (diuji `0.28.1`) dan `httpcore>=1.0.0,<1.1.0` (diuji `1.0.9`) di `pyproject.toml` dengan pemeriksaan *fail-fast* `check_http_stack_compatibility()`.
- **Scope, Dashboard, Adapter, & XSS:** Blokir rentang CIDR yang memuat IP metadata cloud (termasuk IPv4-mapped IPv6 meski `allow_internal=True`), autentikasi dashboard *fail-closed* wajib token ephemeral non-kosong (`#token=...` → cookie `HttpOnly; SameSite=Strict`), `cwd` target tervalidasi untuk `gosec`, opt-in eksplisit registry untuk `semgrep`, penyamaran path berkas sensitif (`[SENSITIVE_FILE]`) pada `gitleaks`, serta jeda rate-limit pada safe-marker XSS.
- **CI & Governance Open Source:** Menambahkan workflow SHA-pinned `.github/workflows/ci.yml` (`test`, `static-analysis` termasuk `pip-audit`, `secret-scan`, `package-build`), `CODE_OF_CONDUCT.md`, `.github/CODEOWNERS`, template Issue & PR, pembaruan `SECURITY.md`/`CONTRIBUTING.md`/`README.md`, serta 27 pengujian keamanan baru (`test_prepub_remediation.py`, `test_transport_security.py` — total diverifikasi **105 passed**).

### Hardening Audit Kesiapan Publikasi Lanjutan
- **DNS Pinning & Scope Check pada TLS Engine (`engines/tls_engine.py`):** Memblokir alamat metadata literal secara default dan (saat `scope_manager` diteruskan dari `ScanOrchestrator`) me-resolve DNS sekali melalui `resolve_host_bounded()`, memvalidasi seluruh IP, serta memakai kembali IP hasil pinning saat verifikasi ulang sertifikat (mencegah DNS rebinding/TOCTOU pada handshake TLS).
- **Integritas `finding_id` & Deadline di `ScanOrchestrator` (`core/orchestrator.py`):** Menyamakan penetapan `finding_id` unik per pemindaian pada jalur `CANCELLED` (mencegah penimpaan baris temuan scan sebelumnya di SQLite) dan membuat `check_deadline()` menghentikan tahap engine bawaan berikutnya saat batas waktu total tercapai.
- **Sinkronisasi Dokumentasi:** Memperbarui `README.md` (catatan autentikasi dashboard dan perintah pengujian) serta `PRIVACY.md` (klarifikasi perilaku `gitleaks --redact` pada berkas sensitif).

### Perbaikan Kualitas Deteksi TLS (Pascarilis v1.1.0)
- **SSLScan Adapter (`adapters/network/tls_tools.py`):** Menambahkan `category="tls"`, `detection_method="sslscan_xml_protocol"` / `"sslscan_xml_cipher"`, status `SUSPECTED`, evidence atribut XML eksplisit, dan `raw_metadata` terstruktur (tanpa menyimpan XML mentah). Protokol nonaktif dan TLS 1.2/1.3 tidak menghasilkan temuan deprecated protocol.
- **testssl.sh Adapter (`adapters/network/tls_tools.py`):** Menambahkan `category="tls"`, `detection_method="testssl_json_check"`, status `SUSPECTED`, `raw_metadata` (`id`, `severity`, `finding`, `port`), interpretasi pasangan `(id, finding)` (`offered` vs `not offered`), serta mengabaikan `WARN` dan `FATAL` sebagai security findings.
- **Built-in TLS Engine (`engines/tls_engine.py`):** Menyeragamkan `category="tls"`, memisahkan `detection_method="tls_socket_handshake"` dan `"x509_certificate_inspection"`, melengkapi `raw_metadata` teknis yang aman, serta memperjelas bahwa handshake default SSL context tidak mengenumerasi seluruh versi TLS server.
- **Pengujian Tambahan:** Menambahkan 5 pengujian TLS baru (`tests/unit/test_adapters.py` +2, `tests/unit/test_tls_engine.py` +3) — total suite terbaru diverifikasi **78 passed** (hasil awal v1.1.0 tetap tercatat sebagai `73 passed`).
- **Portabilitas & Hygiene Repositori:** Mengganti tautan absolut workstation (`file://`) ke tautan relatif repositori atau keterangan artefak lokal, menyamaratakan path workstation pada laporan audit dan fixture uji, serta menambahkan `.gitleaks.toml` dengan allowlist sempit untuk 4 pola sintetis terverifikasi.

## [1.1.0] — 2026-12-22

### Advanced Vulnerability Detection Engine
- **8 Engine Deteksi Bawaan Baru (Modular, Local-First):**
  - `antxs-xss-engine`: deteksi statis AST Python (`Markup`, `jinja2.Environment`), pola DOM/framework multi-bahasa (React/Vue/Angular/PHP/Ruby), inspeksi HTML pasif, dan pemeriksaan refleksi marker alfanumerik aman berizin (hanya `ADVANCED`/`DEEP` + `--authorize`).
  - `antxs-injection-engine`: deteksi statis konstruksi SQL dinamis, ORM raw, command sink, SSTI, deserialisasi (`marshal`/`shelve`/PHP/Java/Ruby), serta error DB/template pasif tanpa payload eksploitasi.
  - `antxs-cookie-engine`: analisis per-cookie (`Secure`, `HttpOnly`, `SameSite`, `__Host-`/`__Secure-`, duplikat, `Domain` luas, masa berlaku panjang, kebocoran URL) dengan pembuangan nilai cookie langsung saat parsing.
  - `antxs-session-engine`: pemeriksaan `Cache-Control` pada respons ber-sesi serta aturan konfigurasi sesi lokal (dengan `SyntheticAccountConfig` berbasis nama env var saja).
  - `antxs-auth-engine`: audit konfigurasi JWT (`verify_signature`, `alg=none`), hashing kata sandi lemah, token reset PRNG non-kriptografis, indikator enumerasi, dan HTTP Basic di HTTP polos.
  - `antxs-access-control-engine`: deteksi statis indikator IDOR/BOLA/BFLA, route admin tanpa guard terlihat, dan mass assignment.
  - `antxs-request-security-engine`: analisis form `POST` tanpa indikator token anti-CSRF, CORS, directive CSP, kekuatan HSTS, `Cache-Control: no-store`, dan konfigurasi `@csrf_exempt`/`CORS_ALLOW_ALL_ORIGINS`.
  - `antxs-ssrf-engine`: analisis statis panggilan HTTP keluar dinamis tanpa allowlist/blokir IP internal, referensi metadata cloud, dan helper kebijakan URL lokal `evaluate_outbound_url_policy()`.
- **Perluasan Engine Eksisting:**
  - `antxs-api-engine`: deteksi route admin/internal, inkonsistensi autentikasi antar-metode HTTP, *excessive response schema*, cek `additionalProperties`, dan hook arsitektur GraphQL (`prepare_graphql_assessment()`).
  - `antxs-code-engine`: pola path traversal, upload file tidak aman, default lemah (`DEBUG = True`, `ALLOWED_HOSTS = ["*"]`), serta pelabelan `detection_method`.
  - `antxs-web-passive`: mengekstrak `fetch_http_snapshot()` agar seluruh engine web pasif berbagi satu permintaan HTTP ter-scope.
- **Korelasi Risiko & Prioritisasi:** Menambahkan `src/antxs/findings/correlation.py` (6 aturan rantai risiko kontekstual dengan disclaimer eksplisit bahwa korelasi bukan bukti eksploitasi) serta dukungan `asset_importance` dan `correlation_bonus` di `findings/risk.py`.
- **Database Skema v2 & Perbaikan Bug Lintas-Scan:** Migrasi idempoten v1→v2 di `database/manager.py` untuk kolom kategori/konteks/metode/korelasi; `finding_id` unik per pemindaian (`ANTXS-<fp10>-<scan6>`) di `ScanOrchestrator` agar `INSERT OR REPLACE` tidak menimpa histori scan lama sambil menjaga `fingerprint` deterministik.
- **Dashboard Lokal v1.1.0:** Menambahkan distribusi kategori, kartu korelasi & status eksekusi engine, status verifikasi `potential`/`not_verified`, dan endpoint perbandingan riwayat `/api/compare` (tetap loopback-only, CSP ketat, nol `innerHTML`, nol CDN).
- **Profil `ADVANCED`:** Menambahkan gate otorisasi eksplisit (`--authorize`) untuk `ScanProfile.ADVANCED` dan `DEEP`.
- **Pengujian & Dokumentasi:** 14 pengujian baru (**73 passed**), 10 dokumen bahasa Indonesia di `docs/v1.1.0/`.
- **Keterbatasan Tercatat:** `semgrep` dan `pip-audit` masih belum terpasang di lingkungan offline (`BLOCKED / NOT RUN`); peringatan `E501` Ruff dan 4 warning isolasi adapter Pylint tetap terdokumentasi jujur.

## [1.0.2] — 2026-12-22

### Remediasi Analisis Statis & Keamanan (Security Remediation Release)
- **Hardening Parser XML (`defusedxml`):** Mengganti `xml.etree.ElementTree` dengan `defusedxml.ElementTree` (`forbid_dtd=True`, `forbid_entities=True`, `forbid_external=True`, batas ukuran `MAX_XML_BYTES = 5 MiB`) pada `adapters/recon/nmap.py` dan `adapters/network/tls_tools.py` (menyelesaikan temuan Bandit `B405`/`B314` dan Ruff `S314`).
- **Dependensi Runtime Baru:** Menambahkan `defusedxml>=0.7.1` pada `pyproject.toml`, `python3-defusedxml` pada `packaging/debian/control.template`, serta memperbarui SBOM CycloneDX 1.5 (32 komponen dengan pemisahan `required` vs `optional`).
- **Perbaikan Tipe Mypy (`strict = true`):** Memperbaiki `src/antxs/security/scope.py` (`single_ip: IPAddress | None = None`) dan `src/antxs/engines/api_engine.py` (penyempitan `raw_components`) sehingga `mypy src/antxs/` lulus dengan **0 error** pada 72 file sumber.
- **Tinjauan Subprocess & Bandit:** Menambahkan suppression sempit `# nosec B404` dan `# nosec B603` dengan penjelasan kontrol keamanan (`shell=False`, array argumen tervalidasi, timeout, reader terbatas, isolasi environment) di `core/subprocess_runner.py` sehingga `bandit -r src/antxs/` melaporkan **0 temuan**.
- **Pembersihan Pylint & Ruff:** Exception chaining `from exc` di `scope.py`, penghapusan clause `ScanCancelledError` redundan di `subprocess_runner.py` dan `web_passive.py`, penyempitan `except` di `dns_engine.py` dan `package_map.py` (skor Pylint `9.99/10`, 4 warning batas isolasi adapter tersisa), migrasi `StrEnum`/`datetime.UTC`, penggabungan `with`, pengurutan impor, dan pemformatan `ruff format` pada 84 berkas Python.
- **Sinkronisasi Versi:** Memperbarui `src/antxs/__init__.py`, `pyproject.toml`, dan badge default di `dashboard/templates/index.html` ke `1.0.2`.
- **Uji Regresi Baru:** Menambahkan `tests/security/test_static_remediation.py` (4 uji baru untuk XXE, billion laughs, DTD, malformed/oversized XML, `components: None`, single IP, dan exception chaining; total **59 passed**).
- **Keterbatasan yang Tetap Tercatat:** `ruff check` masih menyisakan `235` peringatan `E501` (panjang baris > 100 pada teks pesan/deskripsi bahasa Indonesia); `semgrep` dan `pip-audit` belum tersedia di lingkungan offline sehingga belum dijalankan; rilis ini tidak mengklaim bebas seluruh kerentanan.

## [1.0.1] — 2026-12-22

### Hardening Keamanan & Stabilitas
- **Konsistensi Versi:** Mengubah versi menjadi `1.0.1` pada `pyproject.toml`, `src/antxs/__init__.py`, dan `BUILTIN_ENGINES` (mengimpor `__version__`).
- **Izin Filesystem & Skrip Build/Install:** Menambahkan `umask 0022` pada `scripts/install.sh` (dengan opsi `--isolated` + `ANTXS_WHEEL_DIR`) dan `scripts/build_release.sh` (output terpisah ke `release-artifacts/v<VERSION>/` agar rilis v1.0.0 tetap terjaga). Membersihkan 1.181 entri group/world-writable non-symlink di workspace.
- **Scope Manager:** Menutup celah IPv4-mapped IPv6 (`::ffff:169.254.169.254`, `::ffff:127.0.0.1`), memperbaiki pencocokan batas `allowed_urls`, menolak target jaringan non-ASCII, mengecek `is_sensitive_path()` pada path awal maupun hasil `resolve()`, dan mengaktifkan pemeriksaan DNS redirect pada `web_passive.py`.
- **Subprocess Runner:** Validasi `timeout > 0` dan `cwd`, serta reader thread streaming terbatas (`_read_stream_capped`) untuk mencegah OOM/deadlock.
- **Database & Logging:** Menambahkan `secure_sqlite_files()` (`0600` pada `.db`, `-wal`, `-shm`), `check_integrity()`, `backup_to()`, dan `_PrivateRotatingFileHandler` (`0600` pada file log rotasi).
- **Redaksi & Dashboard:** Redaksi menyeluruh multi-cookie `Cookie:`, Google API key (`AIza...`), dan header PEM terpotong; validasi ketat `Host` (termasuk IPv6 `[::1]:8765`, menolak kosong) dan `Origin` (menolak `null` dan userinfo); CSP khusus bebas skrip pada rute `/reports/*/html`.
- **Engine Bawaan:** Menambahkan enumerasi `CNAME`, `MX`, `NS` pada `dns_engine.py`, serta pernyataan eksplisit metadata-only pada `inspect_jwt_configuration()`.
- **Pengujian & Dokumentasi Audit:** Menambahkan `tests/security/test_v101_hardening.py` (12 kasus uji baru, total 55 pengujian) dan 7 laporan audit bahasa Indonesia di `docs/audit/`.
- **SBOM:** Diperluas mencakup 31 komponen pustaka langsung dan transitif.

## [1.0.0] — 2026-12-22

### Diperbaiki & Ditingkatkan (Audit Update Manager)
- **Mapping Paket Eksplisit (`antxs/updates/package_map.py`):** Memisahkan nama komponen, executable, subcommand (`npm audit`, `composer audit`, `syft scan`, `trivy fs`, `lynis audit system`), package manager (`apt`, `pipx`, `gem`, `github_release`), dan nama paket terverifikasi (`zaproxy`, `testssl.sh`, `npm`, `composer`). Tidak lagi membuat perintah `apt` generik untuk tool tanpa mapping terverifikasi atau binary di luar paket APT sistem.
- **Parser Versi Ketat (`antxs/core/version_utils.py`):** Menghapus kode ANSI sebelum parsing (memperbaiki pembacaan `testssl` `3.2.4` agar tidak salah membaca `OpenSSL 3.6.5`), mengabaikan versi runtime/dependency (`GoVersion`, `SchemaVersion`, `PHP version`, `OpenSSL`, `bash`), serta menolak string placeholder (`dev`, `[not provided]`, `version is set by build process`).
- **Status Jujur & Deteksi Timeout:** Membedakan `missing`, `templates_missing`, `version_unavailable`, `version_placeholder`, `version_timeout`, `restricted`, `wrong_binary`, `unmapped_package`, dan `local_only_not_checked`; tidak pernah mengklaim `up_to_date` tanpa pemeriksaan online aktual.
- **Optimasi Performa:** Batch lookup `dpkg -S` dan `dpkg-query` mengurangi waktu pemeriksaan inventaris dan pengujian secara signifikan.
- **Uji Regresi:** Menambahkan `tests/unit/test_update_manager_accuracy.py` (8 kasus uji baru, total 43 test lulus).

### Ditambahkan
- **Core & Keamanan:** `ConfigurationManager` (YAML), `DatabaseManager` (SQLite WAL + izin `0600`), logging JSON berotasi teredaksi, `ScopeManager` ketat (validasi format, blokir metadata/internal default, redirect scope lock), `privacy.py` blocklist file sensitif, `redaction.py`, dan `subprocess_runner.py` (`shell=False`, isolasi `HOME` sementara, timeout, pembatalan).
- **Engine Bawaan (Offline/Pure-Python):** `antxs-web-passive`, `antxs-tls`, `antxs-dns`, `antxs-api-engine` (OpenAPI 3.x/Swagger 2.0 & JWT), dan `antxs-code-engine` (pola secret teredaksi, Python AST, Dockerfile, requirements.txt).
- **Registry & Adapter Modular:** Integrasi adapter defensif untuk Nmap, WhatWeb, HTTPx Toolkit (`httpx-toolkit`), Katana, DNSx, Subfinder, WAFW00F, Nuclei (pengecualian template intrusif), Nikto, OWASP ZAP, SSLScan, testssl.sh, Semgrep (`--metrics=off`), Bandit, Gosec, Brakeman, Gitleaks (`--redact`), Trivy, Syft, OSV-Scanner, Grype, pip-audit, npm audit, Composer audit, Checkov, Kubescape, kube-bench, dan Lynis.
- **Intelijen & Temuan:** Katalog offline terversi untuk OWASP Top 10:2025, ASVS 5.0.0, API Security Top 10:2023, dan CWE (tanpa CVE/CVSS fiktif), deduplikasi lintas alat, dan skor prioritas risiko deterministik.
- **Pelaporan Lokal:** Generator HTML (self-contained offline + CSP + escaping XSS), JSON (skema v1.0), SARIF 2.1.0, dan PDF (ReportLab).
- **CLI & Dashboard Lokal:** Antarmuka Typer/Rich lengkap (`doctor`, `tools`, `scan`, `report`, `history`, `finding`, `update`, `config`, `scope`, `dashboard`) serta dashboard web FastAPI lokal-only (loopback `127.0.0.1`, zero CDN, proteksi Host/Origin/CSP/path traversal).
- **Pengemasan & Skrip:** `scripts/install.sh`, `scripts/uninstall.sh`, `scripts/build_release.sh`, template paket Debian (`packaging/debian/`), serta dokumentasi bahasa Indonesia lengkap.
- **Pengujian:** Suite Pytest mencakup unit, integrasi CLI/dashboard/laporan, dan pengujian keamanan.
