# Kebijakan Keamanan (SECURITY.md)

## Prinsip Keamanan Utama

1. **Hanya Penggunaan Defensif & Berizin:**
   - Profil `quick` dan `standard` berfokus pada inspeksi pasif/dampak rendah.
   - Profil `deep` mewajibkan flag `--authorize` dan pencatatan referensi otorisasi.
   - Alat eksploitasi aktif, brute-force, fuzzing berat, DoS, dan ekstraksi data (mis. `sqlmap`, `commix`, `ffuf`, `masscan`) **dinonaktifkan secara kebijakan** (`excluded_policy`).
2. **Eksekusi Subprocess Aman:**
   - Seluruh pemanggilan alat eksternal menggunakan daftar argumen (`list[str]`), **`shell=False`**, validasi argumen, timeout eksplisit, isolasi direktori `HOME` sementara, dan penghentian process group saat batal/timeout.
3. **Pembatasan Scope Ketat:**
   - Alamat metadata cloud (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`) selalu diblokir.
   - Alamat loopback/RFC1918/internal diblokir default kecuali `--allow-internal` diaktifkan secara eksplisit.
   - Redirect HTTP lintas domain di luar scope dihentikan otomatis.
4. **Perlindungan File & Bukti Sensitif:**
   - File sensitif (`.env`, `.env.local`, `.env.production`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `credentials.json`, `secrets.json`) dilewati otomatis.
   - Bukti dan log disamarkan (redacted) sebelum ditulis ke SQLite atau laporan.
5. **Hardening Dashboard Lokal:**
   - Hanya mengikat ke antarmuka loopback (`127.0.0.1`, `localhost`, `::1`).
   - Header keamanan ketat: CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, validasi `Host` & `Origin`, dan pencegahan path traversal pada unduhan laporan.

## Melaporkan Kerentanan

Karena ANTXS dikembangkan secara local-first tanpa repositori publik otomatis, catat dan tangani temuan keamanan langsung di lingkungan lokal tim pemilik proyek. Jangan melampirkan file `.env`, private key, atau kredensial nyata dalam laporan bug.
