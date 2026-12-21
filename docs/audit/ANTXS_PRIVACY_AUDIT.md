# Audit Privasi ANTXS v1.0.1

- **Tanggal Asesmen:** 2026-12-22
- **Ruang Lingkup:** `src/antxs/`, `security/privacy.py`, `security/redaction.py`, `security/permissions.py`, `core/logging_setup.py`, `dashboard/`, `reporting/`, `updates/`.
- **Metode:** Inspeksi kode, uji AST otomatis (`test_security_controls.py`, `test_v101_hardening.py`), dan pemeriksaan izin filesystem.

## Hasil Verifikasi
1. **Zero Cloud AI / Zero Telemetry:** Tes AST memastikan tidak ada impor modul `openai`, `anthropic`, `sentry_sdk`, `posthog`, `mixpanel`, `amplitude`, atau `bugsnag`, dan tidak ada URL analytics/cloud AI di `src/antxs/`.
2. **Proteksi File Sensitif:** `.env`, `.env.local`, `.env.production`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `credentials.json`, `secrets.json`, `.ssh`, `.gnupg`, `.aws`, dan `.kube` diblokir pada `ScopeManager` (cek path asal maupun hasil `resolve()`) dan dilewati di `code_engine.py`. `.env.example` tetap diizinkan.
3. **Redaksi Otomatis Diperkuat:** Menyamarkan header `Authorization` (termasuk skema bebas), seluruh pasangan pada header multi-cookie `Cookie:`, `Set-Cookie`, JWT, AWS key, Google API key (`AIza...`), token GitHub/GitLab/Slack, assignment password/secret/api_key, blok PEM penuh maupun header PEM terpotong, dan kredensial userinfo URL.
4. **Izin Penyimpanan Lokal:** Direktori `data/`, `data/logs/`, `reports/`, dan `backups/` disetel `0700`; `antxs.db` beserta sidecar `-wal`/`-shm`, `config.yaml`, `antxs.log` (termasuk file rotasi), laporan, dan arsip backup disetel `0600`.
5. **Tidak Ada Upload / Sinkronisasi Tersembunyi:** Tidak ada kode upload source code, laporan, maupun auto-update diam-diam.

## Catatan Transparansi
- Aturan privasi proyek lokal ANTXS tidak mengendalikan pemrosesan konteks oleh penyedia IDE eksternal saat kode dikirim secara eksplisit ke sesi model.
