# Autentikasi, Otorisasi, CSRF/Headers, & SSRF ANTXS v1.1.0

Modul:
- [auth_engine.py](file:///home/kali/DEVELOPER/ANTXS/src/antxs/engines/auth_engine.py)
- [access_control_engine.py](file:///home/kali/DEVELOPER/ANTXS/src/antxs/engines/access_control_engine.py)
- [request_security_engine.py](file:///home/kali/DEVELOPER/ANTXS/src/antxs/engines/request_security_engine.py)
- [ssrf_engine.py](file:///home/kali/DEVELOPER/ANTXS/src/antxs/engines/ssrf_engine.py)

## Authentication Security (`antxs-auth-engine`)
- Memeriksa konfigurasi penonaktifan verifikasi tanda tangan JWT (`verify_signature: False`), allowlist `algorithms` yang memuat `'none'`, hashing kata sandi lemah (`MD5`/`SHA1`), pembuatan token reset/OTP dengan PRNG non-kriptografis (`random`/`Math.random`), serta pesan error yang berpotensi membedakan akun terdaftar.
- Memeriksa header `WWW-Authenticate: Basic` pada koneksi HTTP polos.
- **Tidak ada brute-force, credential stuffing, password spraying, atau enumerasi akun nyata.**

## Access Control & Authorization (`antxs-access-control-engine`)
- Mendeteksi secara statis route administratif/internal (`/admin`, `/internal`, `/manage`, `/roles`, `/permissions`) tanpa guard otorisasi terlihat di blok handler.
- Mendeteksi route ber-parameter ID objek tanpa indikasi pemeriksaan kepemilikan (indikator IDOR/BOLA).
- Mendeteksi pola mass assignment dari body request mentah.
- Pengujian otorisasi dinamis dilewati secara jujur karena memerlukan minimal dua akun uji sintetis di staging berizin.

## CSRF, CORS, & Security Headers (`antxs-request-security-engine`)
- Mendeteksi form HTML `POST` tanpa indikator field anti-CSRF (`csrf`, `xsrf`, `_token`, `authenticity_token`, `__requestverificationtoken`).
- Memeriksa kombinasi CORS wildcard + credentials, ketiadaan `Vary: Origin`, directive CSP longgar (`*`, `data:`, absen `object-src`/`frame-ancestors`), kekuatan HSTS (`max-age < 15768000`), serta ketiadaan `Cache-Control: no-store` pada respons ber-sesi/form.
- Memeriksa konfigurasi `@csrf_exempt`, `WTF_CSRF_ENABLED = False`, dan `CORS_ALLOW_ALL_ORIGINS = True`.

## SSRF & Outbound Request Security (`antxs-ssrf-engine`)
- Mendeteksi panggilan klien HTTP keluar dinamis tanpa indikasi allowlist/blokir IP internal (Python AST & regex JS/TS/PHP/Java/Go).
- Mendeteksi referensi literal endpoint metadata cloud untuk tinjauan manual.
- Menyediakan helper lokal `evaluate_outbound_url_policy()` yang menolak `169.254.169.254` dan `::ffff:169.254.169.254` tanpa mengirim permintaan jaringan apa pun.
