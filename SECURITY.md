# Kebijakan Keamanan (SECURITY.md)

## Prinsip Keamanan Utama

1. **Hanya Penggunaan Defensif & Berizin (Authorized Testing):**
   - Profil `quick` dan `standard` berfokus pada inspeksi pasif dan dampak rendah.
   - Profil **`advanced` dan `deep`** mewajibkan flag `--authorize` dan pencatatan referensi otorisasi eksplisit.
   - Pengujian hanya boleh dilakukan terhadap sistem, aplikasi, API, atau repositori yang Anda miliki atau memiliki izin tertulis resmi.
   - Alat eksploitasi aktif, brute-force, fuzzing berat, DoS, dan ekstraksi data (mis. `sqlmap`, `commix`, `ffuf`, `masscan`) **dinonaktifkan secara kebijakan** (`excluded_policy`).
2. **Eksekusi Subprocess Aman:**
   - Seluruh pemanggilan alat eksternal menggunakan daftar argumen (`list[str]`), **`shell=False`**, validasi argumen, timeout eksplisit, isolasi direktori `HOME` sementara, dan penghentian process group saat batal/timeout.
   - Adapter yang memakai path relatif (mis. `gosec ./...`) wajib menjalankan proses pada direktori target tervalidasi (`cwd`), bukan direktori kerja pemanggil.
3. **Pembatasan Scope & Anti-DNS Rebinding:**
   - Alamat metadata cloud (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`) selalu diblokir pada IP tunggal, URL, IPv4-mapped IPv6, maupun rentang CIDR yang memuat alamat tersebut (termasuk saat `--allow-internal` aktif).
   - Alamat loopback/RFC1918/internal diblokir default kecuali `--allow-internal` diaktifkan secara eksplisit.
   - Klien HTTP pasif dan marker aman memakai transport ter-pin IP (`ScopePinnedNetworkBackend`) dengan `trust_env=False` (tanpa proxy environment) dan `max_keepalive_connections=0` sehingga IP yang dihubungi adalah IP hasil validasi `ScopeManager`, sekaligus mempertahankan header `Host` dan verifikasi SNI/TLS asli.
   - Redirect HTTP lintas domain atau menuju IP terlarang dihentikan otomatis.
4. **Perlindungan File & Bukti Sensitif:**
   - Engine kode internal melewati file sensitif (`.env`, `.env.local`, `.env.production`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `credentials.json`, `secrets.json`) secara otomatis.
   - Adapter `gitleaks` tetap memindai seluruh berkas agar kebocoran kredensial tidak tersembunyi, tetapi selalu menjalankan `--redact` dan menyamarkan nama/path berkas sensitif (`[SENSITIVE_FILE]`) pada laporan.
   - Bukti dan log disamarkan (redacted) sebelum ditulis ke SQLite atau laporan.
5. **Hardening & Threat Model Dashboard Lokal:**
   - Hanya mengikat ke antarmuka loopback (`127.0.0.1`, `localhost`, `::1`).
   - Header keamanan ketat: CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, validasi `Host` & `Origin`, dan pencegahan path traversal pada unduhan laporan.
   - `create_dashboard_app()` bersifat **fail-closed**: parameter `auth_token` wajib diisi non-kosong (token kosong/whitespace ditolak dengan `ValueError`, tanpa mode default tanpa autentikasi).
   - Perintah `antxs dashboard` membuat token sesi acak sementara di memori (`secrets.token_urlsafe(32)`) yang tidak disimpan ke disk atau log; fragment URL (`#token=...`) ditukar ke cookie `HttpOnly; SameSite=Strict`.
   - **Batasan threat model multi-user:** pada sistem Linux multi-user, pengguna lokal yang memperoleh akses ke terminal/token aktif pengguna lain tetap dapat berinteraksi dengan loopback. Jalankan dashboard hanya pada akun pengguna tepercaya.

## Melaporkan Kerentanan (Responsible Disclosure)

**JANGAN** memposting detail kerentanan, proof-of-concept exploit, file `.env`, private key, atau kredensial nyata di GitHub Issue publik, Pull Request, maupun diskusi umum.

### Saluran Pelaporan Privat
- Gunakan fitur **GitHub Private Vulnerability Reporting** pada tab *Security* repositori resmi `https://github.com/HAFIZH080116/ANTXS/security/advisories`.
- *Catatan status aktivasi:* fitur Private Vulnerability Reporting harus diaktifkan secara manual oleh maintainer di pengaturan repositori GitHub. Sebelum fitur tersebut terkonfirmasi aktif pada repositori publik, jangan membuka detail kerentanan di issue publik — tunggu hingga saluran privat tersedia.

### Informasi yang Perlu Disertakan
1. Versi ANTXS dan lingkungan (versi Kali/Linux dan Python).
2. Lokasi kode/fitur terdampak (file, fungsi, atau perintah CLI).
3. Langkah reproduksi yang aman dan minimal (gunakan fixture lokal, bukan target nyata).
4. Perkiraan dampak keamanan dan saran mitigasi (bila ada).

### Proses Triage & Koordinasi
- Maintainer akan meninjau laporan yang masuk, memvalidasi reproduksi secara lokal, menyusun perbaikan pada branch khusus, dan berkoordinasi mengenai jadwal rilis patch serta pemberitahuan publik setelah perbaikan tersedia.
- Karena ANTXS dikelola secara bertahap oleh maintainer komunitas, waktu respons ditangani berdasarkan prioritas risiko (`CRITICAL`/`HIGH` didahulukan) tanpa jaminan SLA formal.
