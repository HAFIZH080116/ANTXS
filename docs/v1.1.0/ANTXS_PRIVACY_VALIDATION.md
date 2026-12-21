# Validasi Privasi & Keamanan Lokal ANTXS v1.1.0

## Kontrol Privasi yang Diterapkan
1. **Zero Telemetry & Zero Cloud AI:** Tidak ada SDK analitik, telemetri, pelaporan error eksternal, maupun API AI cloud yang ditambahkan di v1.1.0.
2. **Redaksi Otomatis & Penyimpanan Cookie Aman:**
   - `parse_set_cookie()` langsung membuang nilai cookie sebelum objek `ParsedCookie` dibuat.
   - `SyntheticAccountConfig` hanya menyimpan referensi nama environment variable, bukan password/token.
   - `create_finding()` menjalankan `redact_text()`/`redact_mapping()` untuk seluruh bukti, lokasi, dan metadata.
3. **File Sensitif Tetap Dilewati:**
   - `iter_safe_source_files()` selalu memanggil `is_sensitive_path()` (melewati `.env`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `credentials.json`, `secrets.json`) dan melewati symlink.
4. **Pembatasan Jaringan & Anti-Eksploitasi:**
   - Mode default sepenuhnya statis/pasif (tidak mengirim payload XSS/SQLi/CMDi).
   - Marker refleksi alfanumerik aman di `xss_engine.py` hanya berjalan pada profil `ADVANCED`/`DEEP` dengan flag `--authorize` dan pengecekan scope per permintaan.
   - `ssrf_engine.py` tidak pernah mengakses endpoint metadata cloud atau callback eksternal.
   - `dashboard/server.py` hanya mengizinkan `Host` loopback (`127.0.0.1`, `localhost`, `::1`), validasi `Origin` ketat, CSP ketat, proteksi path traversal, tanpa CDN eksternal, dan tanpa `innerHTML` di `app.js`.
5. **Izin Berkas & Basis Data Lokal:**
   - Database SQLite, sidecar `-wal`/`-shm`, log rotasi, konfigurasi YAML, dan laporan disimpan lokal dengan izin `0600` (direktori `0700`).
6. **Preservasi Rilis & Tidak Ada Publikasi:**
   - Rilis `v1.0.0`, `v1.0.1`, `v1.0.2`, dan seluruh arsip backup di `backups/` dipertahankan utuh.
   - Tidak ada operasi `git push`, pembuatan repositori jarak jauh, atau unggahan artefak ke internet.

## Keterbatasan Penting
Aturan privasi di dalam kode sumber dan kebijakan lokal ANTXS ini hanya mengontrol perilaku runtime aplikasi ANTXS. Aturan ini **tidak** mengendalikan pemrosesan konteks model oleh penyedia IDE cloud apabila kode sumber dibuka atau dikirim sebagai konteks percakapan.
