# Laporan Pengujian Engine Bawaan, Dashboard, Database & Pelaporan — ANTXS v1.0.1 (Evaluasi v1.0.2)

- **Tanggal Asesmen:** 2026-12-22
- **Suite Otomatis:** `pytest -v` → **`55 passed in 22.36s`**.

## 1. Lima Engine Bawaan
| Engine | Kasus Uji Aktual | Hasil |
|---|---|---|
| `antxs-web-passive` | Server loopback HTTP lokal (CSP, cookie teredaksi, CORS wildcard+credentials, OPTIONS TRACE, `security.txt`, redirect scope DNS). | **PASSED** |
| `antxs-tls` | Server loopback TLS sementara dengan sertifikat self-signed X.509 kedaluwarsa 10 hari lagi (`Verification Failure` & `Expiring Soon`). | **PASSED** |
| `antxs-dns` | Mock `getaddrinfo` + `dig` untuk `A`/`AAAA`, `CNAME`, `MX`, `NS`, `SPF`, `DMARC`, `CAA`. Resolusi DNS eksternal offline `NOT_TESTED`. | **PASSED** |
| `antxs-api-engine` | OpenAPI 3.0.3 fixture (HTTP plaintext, tanpa `securitySchemes`, mutating tanpa auth, query parameter sensitif, deprecated) + inspeksi JWT dengan catatan eksplisit metadata-only (tidak memverifikasi tanda tangan/otorisasi). | **PASSED** |
| `antxs-code-engine` | Fixture proyek Python (AST `shell=True`, `yaml.load`, `verify=False`, `eval`, pola token GitHub teredaksi), skip `.env`, Dockerfile (`:latest`, `USER root`), `requirements.txt` tak terkunci. | **PASSED** |

## 2. Dashboard, Database & Pelaporan
- **Dashboard (`test_cli_dashboard.py`, `test_v101_hardening.py`):** bind loopback-only (tolak `0.0.0.0`), IPv6 `[::1]:8765` diterima, `Host` palsu/spoof ditolak (`403`), `Origin: null` & userinfo `http://127.0.0.1@evil.com` ditolak (`403`), CSP ketat (plus `default-src 'none'` untuk `/reports/*/html`), path traversal ditolak (`400`/`404`), tanpa CDN eksternal. **PASSED**.
- **Database & Backup:** uji pada salinan sementara `data/antxs.db` menghasilkan `integrity: (True, 'ok')`, `backup_integrity: (True, 'ok')`; sidecar `-wal`/`-shm` `0600`; file korup memicu `DatabaseError`. Database asli pengguna tidak diubah. **PASSED**.
- **4 Format Laporan (`HTML`, `JSON`, `SARIF 2.1.0`, `PDF`):** seluruh format tervalidasi struktur, redaksi, escaping XSS (`<script>`/`<img onerror>`), dan izin `0600`. **PASSED**.
