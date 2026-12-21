# Laporan Validasi Privasi & Kebocoran Data — ANTXS v1.0.1 (Evaluasi v1.0.2)

- **Tanggal Asesmen:** 2026-12-22
- **Tujuan:** Memastikan arsitektur local-first dan privacy-first tetap terjaga tanpa telemetri, upload tersembunyi, maupun kebocoran kredensial.
- **File Diperiksa:** `privacy.py`, `redaction.py`, `logging_setup.py`, `subprocess_runner.py`, `dashboard/server.py`, `reporting/`, `updates/manager.py`, `updates/package_map.py`, `database/manager.py`, `scripts/*.sh`, dan hasil `grep` URL/jaringan pada seluruh `src/antxs/`.

## Bukti Pemeriksaan
1. **Audit Destinasi Jaringan (`grep` URL/klien HTTP/socket di `src/antxs/`):**
   - Seluruh URL literal merupakan string referensi statis (OWASP, MITRE CWE, CIS, RFC 9116, URL rilis resmi GitHub, `$schema` SARIF 2.1.0).
   - Satu-satunya koneksi jaringan aplikasi berasal dari `web_passive.py` (`httpx.Client`) dan `tls_engine.py` (`socket.create_connection`) ke **target yang diberikan pengguna** di dalam pembatasan `ScopeManager`.
2. **Zero Telemetry / Zero Cloud AI:** diverifikasi otomatis oleh uji AST pada `tests/security/test_security_controls.py` (`PASSED`).
3. **Redaksi Rahasia & File Sensitif:** multi-cookie `Cookie:`, `Set-Cookie`, `Authorization`, JWT, AWS key, Google API key (`AIza...`), token GitHub/GitLab/Slack, assignment password/secret/api_key, blok/header PEM, dan userinfo URL disamarkan otomatis (`PASSED`). `.env`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`, `secrets.json` diblokir pada `ScopeManager` dan `code_engine.py` (`PASSED`).
4. **Izin Penyimpanan Lokal:**
   - `data/`: `700` | `data/antxs.db`: `600` | `data/logs/`: `700` | `reports/`: `700` | `backups/`: `700` | `backups/*.tar.gz`: `600`.
   - `GROUP_WRITABLE_RUNTIME=0`; sisa 34 entri `__pycache__`/`*.pyc` akibat `umask 0000` sandbox telah dikencangkan menjadi `WORLD_WRITABLE_TOTAL=0`.
5. **Tidak Ada Upload / Sinkronisasi / Auto-Update:** `antxs update check --json` melaporkan `check_mode="local_inventory"`, `online_check_performed=false`, dan `0` item `up_to_date`.

## Catatan Transparansi IDE
- Kontrol privasi tingkat aplikasi ANTXS tidak mengendalikan pemrosesan konteks kode oleh penyedia cloud IDE ketika kode dikirim secara eksplisit ke sesi model. Untuk kerahasiaan absolut, gunakan model lokal offline.
