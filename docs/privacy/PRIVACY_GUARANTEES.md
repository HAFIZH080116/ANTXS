# Jaminan Privasi ANTXS

- **Penyimpanan 100% Lokal:** Seluruh konfigurasi, SQLite, log, dan laporan tetap di mesin pengguna.
- **Tanpa Telemetri & Tanpa Cloud AI:** Diuji secara otomatis oleh `tests/security/test_security_controls.py` bahwa kode sumber `src/antxs/` tidak mengandung referensi SDK cloud AI atau analytics pihak ketiga.
- **File Sensitif Dilindungi:** `.env`, `.env.local`, `.env.production`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `credentials.json`, dan `secrets.json` selalu dilewati oleh pemindai lokal dan ditolak sebagai file scope.
- **Tanpa Sinkronisasi Tersembunyi:** Tidak ada mekanisme upload, webhook, atau auto-update diam-diam.
