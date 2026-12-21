# Arsitektur ANTXS v1.1.0 — Advanced Vulnerability Detection Engine

## Ringkasan
ANTXS v1.1.0 memperluas platform dari sekadar orkestrator alat eksternal menjadi **platform deteksi kerentanan berlapis** dengan 13 engine defensif bawaan (pure-Python, offline-friendly) yang berbagi satu antarmuka standar (`DetectionEngine`) dan satu snapshot HTTP pasif (`HttpSnapshot`).

## Lapisan Arsitektur
1. **Validasi Scope & Otorisasi (`ScopeManager`):** Mengunci setiap target ke domain/URL/IP/CIDR/path lokal yang valid. Profil `ADVANCED` dan `DEEP` wajib menyertakan otorisasi eksplisit (`--authorize`).
2. **Konteks Bersama (`src/antxs/engines/base_engine.py`):**
   - `HttpSnapshot`: respons GET tunggal yang dipakai ulang oleh engine web pasif sehingga target tidak dibebani permintaan berulang.
   - `EngineContext`: membawa target tervalidasi, `ScopeManager`, profil, timeout, rate limit, `cancel_event`, dan `http_snapshot`.
   - `iter_safe_source_files()`: melewati file sensitif (`.env`, `*.key`, `*.pem`, `credentials.json`, dll.), symlink, direktori terabaikan, file > 1 MiB, dan batas 2.000 file.
3. **Engine Deteksi Bawaan (13 Engine):**
   - Awal: `antxs-web-passive`, `antxs-tls`, `antxs-dns`, `antxs-api-engine`, `antxs-code-engine`.
   - Baru v1.1.0: `antxs-xss-engine`, `antxs-injection-engine`, `antxs-cookie-engine`, `antxs-session-engine`, `antxs-auth-engine`, `antxs-access-control-engine`, `antxs-request-security-engine`, `antxs-ssrf-engine`.
4. **Normalisasi, Deduplikasi, Korelasi, & Risiko:**
   - `create_finding()`: menambahkan `category`, `context`, dan `detection_method` sambil meredaksi seluruh bukti dan memetakan OWASP/CWE tanpa memalsukan CVSS/CVE.
   - `deduplicate_findings()`: menggabungkan temuan ber-fingerprint sama lintas alat dan mempertahankan status `potential` / `not_verified`.
   - `ScanOrchestrator`: menetapkan `finding_id` unik per pemindaian (`ANTXS-<fp10>-<scan6>`) agar histori lintas pemindaian di SQLite tidak saling menimpa, sementara `fingerprint` tetap deterministik untuk perbandingan scan.
   - `correlate_findings()`: membangun rantai risiko kontekstual tanpa mengklaim korelasi sebagai bukti eksploitasi.
   - `prioritize_findings()`: menghitung skor risiko lokal (0–10) dengan dukungan `asset_importance` (0,5–1,5) dan `correlation_bonus` (+0,4).
5. **Persistensi SQLite Skema v2 (`database/manager.py`):**
   - Migrasi idempoten otomatis dari v1 ke v2 (`ALTER TABLE ADD COLUMN`) yang mempertahankan seluruh baris lama.
   - Kolom baru: `category_counts_json`, `correlation_groups_json` (`scans`) serta `category`, `context`, `detection_method`, `correlation_group_id`, `correlation_note` (`findings`).
6. **Pelaporan & Dashboard Lokal:**
   - Laporan HTML, JSON, SARIF 2.1.0, dan PDF menyertakan kategori, metode deteksi, status verifikasi, dan korelasi.
   - Dashboard FastAPI lokal-only (`127.0.0.1`) menampilkan distribusi kategori, korelasi, status eksekusi engine, serta fitur perbandingan riwayat (`/api/compare`).

## Catatan Keamanan
Seluruh pemrosesan dilakukan secara lokal. Aturan privasi di tingkat aplikasi ini tidak mengontrol pemrosesan konteks oleh penyedia IDE cloud bila kode dibuka di IDE berbasis cloud.
