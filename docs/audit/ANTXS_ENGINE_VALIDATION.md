# Validasi Engine Bawaan ANTXS v1.0.1

- **Tanggal Asesmen:** 2026-12-22
- **Ruang Lingkup:** 5 engine bawaan di `src/antxs/engines/` beserta `findings/` dan `intelligence/`.

| Engine | Cakupan Validasi | Peningkatan v1.0.1 | Status |
|---|---|---|---|
| `antxs-web-passive` | HTTP status, CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, atribut cookie (teredaksi), CORS, OPTIONS, `security.txt`, stack trace. | `is_redirect_in_scope(..., resolve_dns=not target.is_internal)` untuk mitigasi redirect ke DNS rebinding metadata. | PASS (uji loopback HTTP lokal) |
| `antxs-tls` | Validasi rantai/hostname, kedaluwarsa, `not_before`, algoritma tanda tangan lemah, ukuran kunci RSA/EC, versi protokol TLS. | Ditambahkan uji TLS loopback dengan sertifikat X.509 sementara (deteksi `Verification Failure` dan `Expiring Soon`). | PASS (uji loopback TLS lokal) |
| `antxs-dns` | Resolusi `A`/`AAAA`, `SPF`, `DMARC`, `CAA`, penanganan gagal DNS. | Diperluas mengumpulkan `CNAME`, `MX`, dan `NS` via `dig` (`shell=False`) serta diuji dengan mock. | PASS (uji mock; DNS eksternal `NOT_TESTED` offline) |
| `antxs-api-engine` | OpenAPI 3.x / Swagger 2.0 (HTTP plaintext, missing `securitySchemes`, API key di query, Basic auth, mutating endpoint tanpa auth, parameter sensitif, deprecated), inspeksi struktur JWT. | Menambahkan catatan eksplisit bahwa decoding JWT hanya memeriksa metadata struktur dan **TIDAK memverifikasi tanda tangan kriptografi atau perilaku otorisasi server**. | PASS (uji fixture lokal) |
| `antxs-code-engine` | Pola secret (teredaksi), AST Python (`shell=True`, `eval`, `exec`, `pickle`, `yaml.load`, `verify=False`, `md5`/`sha1`), Dockerfile (`:latest`, `USER root`, tanpa `USER`), `requirements.txt` tak terkunci. | Melewati file sensitif, tidak pernah menyimpan nilai secret mentah. | PASS (uji fixture lokal & `tests/fixtures/`) |

## Pelaporan & Intelijen
- Deduplikasi lintas alat menaikkan `confidence` tanpa pernah otomatis menandai `confirmed` dari satu scanner.
- Pemetaan standar OWASP Top 10:2025, ASVS 5.0.0, API Security Top 10:2023, dan CWE terverifikasi tanpa CVE/CVSS fiktif.
- Keempat format laporan (**HTML**, **JSON**, **SARIF 2.1.0**, **PDF**) diuji end-to-end dengan redaksi bukti dan escaping XSS.
