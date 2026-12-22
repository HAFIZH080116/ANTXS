# ANTXS
### One Platform. Every Security Layer. Stronger Protection.

**Simple to Use. Powerful Under the Hood.**

ANTXS adalah platform asesmen keamanan siber terpadu berbasis **Python**, dirancang khusus untuk **Kali Linux** dengan prinsip **local-first**, **privacy-first**, dan antarmuka CLI yang sangat sederhana serta dashboard web lokal opsional.

---

## Fitur Utama

- **Engine Defensif Bawaan (berjalan bahkan offline/tanpa tool eksternal):**
  - Inspeksi HTTP pasif: security headers (CSP, HSTS, X-Frame-Options, COOP, Referrer-Policy, Permissions-Policy), atribut cookie (`Secure`, `HttpOnly`, `SameSite`), CORS, metode HTTP, dan kebocoran stack trace.
  - Inspeksi TLS/X.509: protokol TLS, masa berlaku sertifikat, algoritma tanda tangan, ukuran kunci RSA/ECDSA.
  - Inspeksi DNS defensif: resolusi A/AAAA, SPF, DMARC, dan CAA.
  - **13 Engine Deteksi Bawaan (v1.1.0):** Selain Web Passive, TLS/X.509, DNS, API (`OpenAPI/Swagger/JWT`, *excessive response schema*, inkonsistensi auth, hook GraphQL), dan Code (`path traversal`, file upload, default lemah), kini tersedia engine khusus untuk **XSS** (statis AST/regex, pasif HTML, marker alfanumerik aman berizin), **Injection** (SQL/ORM/command/SSTI/deserialisasi/error pasif), **Cookie**, **Session**, **Authentication**, **Access Control** (IDOR/BOLA/BFLA/mass assignment), **CSRF & Headers**, dan **SSRF** (statis + helper kebijakan URL lokal).
  - **Korelasi Risiko & Perbandingan Riwayat:** Rantai korelasi lintas-temuan transparan (tanpa mengklaim korelasi sebagai bukti eksploitasi) serta fitur perbandingan scan di dashboard lokal (`/api/compare`).
- **Adapter Modular Kali/Linux:** Nmap (profil aman TCP connect), WhatWeb, HTTPx Toolkit (`httpx-toolkit`, menghindari benturan dengan Python `httpx`), Katana, DNSx, Subfinder, WAFW00F, Nuclei (mengecualikan template intrusif/DoS/exploit), Nikto, OWASP ZAP, SSLScan, testssl.sh, Semgrep, Bandit, Gosec, Brakeman, Gitleaks (`--redact`), Trivy, Syft, OSV-Scanner, Grype, pip-audit, npm audit, Composer audit, Checkov, Kubescape, kube-bench, dan Lynis.
- **Scope Manager Ketat:** Memblokir karakter berbahaya, metadata cloud (`169.254.169.254`), alamat internal/localhost (kecuali `--allow-internal`), serta redirect lintas domain di luar scope.
- **Intelijen & Pelaporan Lokal:** Pemetaan **OWASP Top 10:2025**, **OWASP ASVS 5.0.0**, **OWASP API Security Top 10:2023**, dan **CWE**, deduplikasi lintas alat, skor prioritas risiko transparan, serta ekspor laporan **HTML**, **JSON**, **SARIF 2.1.0**, dan **PDF** sepenuhnya secara lokal.
- **Dashboard Lokal-Only:** Berjalan ketat pada loopback `127.0.0.1` dengan autentikasi token sesi ephemeral wajib (`#token=...` → cookie `HttpOnly; SameSite=Strict`, *fail-closed*), CSP, perlindungan DNS-rebinding (`Host`), dan CSRF (`Origin`), tanpa CDN eksternal.
- **Privasi Ketat:** Zero telemetry, zero cloud AI API, zero upload kode sumber, redaksi bukti otomatis, dan izin file lokal `0600`/`0700`.

---

## Mulai Cepat

Pola perintah ANTXS selalu konsisten:

`command` → `subcommand` → `option/flag` → `argument`

```bash
antxs                                    # Tampilkan panduan singkat & status
antxs doctor                             # Cek Kali Linux, Python, venv, & tool
antxs tools                              # Daftar engine & adapter beserta status
antxs scan example.com                   # Pemindaian cepat & aman (profil quick)
antxs scan ./proyek --profile standard   # Audit kode lokal & Dockerfile
antxs scan example.com --profile advanced --authorize --auth-ref TIKET-001 # Profil lanjutan berizin
antxs report latest                      # Ringkasan laporan pemindaian terbaru
antxs update check                       # Cek status versi (read-only)
antxs dashboard                          # Dashboard lokal di http://127.0.0.1:8765
```

---

## Instalasi Singkat (Kali Linux)

Gunakan installer virtual environment agar tidak mengubah paket Python sistem:

```bash
bash scripts/install.sh
```

Lihat panduan lengkap di [docs/installation/INSTALLATION.md](docs/installation/INSTALLATION.md).

---

## Menjalankan Pengujian

```bash
python -m pytest -o addopts="-ra" -q
mypy src/antxs/
ruff format --check src/ tests/
ruff check --ignore=E501 src/ tests/
bandit -r src/antxs/
gitleaks detect --source . --config .gitleaks.toml --redact --no-banner
```

Seluruh pengujian otomatis memakai fixture lokal, mock, dan server loopback sementara (tanpa memindai target eksternal).

---

## Dokumentasi

- [Panduan Instalasi](docs/installation/INSTALLATION.md)
- [Panduan Pengguna](docs/user-guide/USER_GUIDE.md)
- [Referensi Perintah](docs/user-guide/COMMAND_REFERENCE.md)
- [Integrasi Alat Keamanan](docs/user-guide/TOOL_INTEGRATION.md)
- [Arsitektur Sistem](docs/architecture/ARCHITECTURE.md)
- [Kontrol Keamanan](docs/security/SECURITY_CONTROLS.md)
- [Jaminan Privasi](docs/privacy/PRIVACY_GUARANTEES.md)
- [Pemecahan Masalah (Troubleshooting)](docs/user-guide/TROUBLESHOOTING.md)
- [Panduan Pengembangan](docs/development/DEVELOPMENT.md)
- [SECURITY.md](SECURITY.md) | [PRIVACY.md](PRIVACY.md) | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | [CONTRIBUTING.md](CONTRIBUTING.md) | [CHANGELOG.md](CHANGELOG.md)

---

## Batasan & Etika Penggunaan

ANTXS dirancang hanya untuk **asesmen keamanan defensif** pada sistem, aplikasi, API, dan kode sumber yang Anda miliki atau memiliki otorisasi eksplisit. Alat eksploitasi aktif, brute-force, DoS, dan ekstraksi data dinonaktifkan dari eksekusi otomatis demi keamanan. Tidak ada pemindai otomatis yang dapat menjamin ketiadaan seluruh kerentanan.

## Lisensi & Alat Pihak Ketiga

- Kode sumber ANTXS dilisensikan di bawah **[MIT License](LICENSE)**.
- Lisensi MIT **hanya mencakup kode ANTXS** — bukan alat keamanan eksternal yang dipanggil melalui adapter (seperti `nmap`, `nuclei`, `testssl.sh`, `sslscan`, `semgrep`, `trivy`, `gitleaks`, dll.).
- Alat eksternal tersebut **tidak didistribusikan bersama ANTXS** dan tetap tunduk pada lisensi masing-masing vendor/proyek (mis. GPL-2.0, GPL-3.0, LGPL-2.1, NPSL, Apache-2.0, atau MIT).
- Pengguna bertanggung jawab mematuhi lisensi alat pihak ketiga, hukum setempat, serta otorisasi tertulis target.
