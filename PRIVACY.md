# Kebijakan Privasi (PRIVACY.md)

ANTXS dibangun dengan prinsip **local-first** dan **privacy-first**.

## Apa yang Disimpan Lokal

Seluruh data runtime ANTXS disimpan secara lokal (default pada `./data/` di workspace atau `~/.local/share/antxs/` saat terpasang sebagai paket) dengan izin akses pemilik saja (`0700` untuk direktori, `0600` untuk file):

- Database riwayat & temuan SQLite (`antxs.db`).
- Konfigurasi lokal (`config.yaml`).
- Log berotasi teredaksi (`logs/antxs.log`).
- Laporan lokal HTML, JSON, SARIF, dan PDF (`reports/`).

## Yang TIDAK Pernah Dilakukan ANTXS

- Tidak mengunggah kode sumber, laporan, atau hasil pemindaian ke server mana pun.
- Tidak memuat telemetri, analytics, atau error-reporting eksternal.
- Tidak menyertakan integrasi cloud AI / LLM / embedding eksternal.
- Tidak menjalankan sinkronisasi remote, backup tersembunyi, atau auto-update diam-diam.
- Tidak membaca/mengekspos isi `.env`, `.env.local`, `.env.production`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `credentials.json`, atau `secrets.json` pada engine kode bawaan. *(Catatan: adapter eksternal `gitleaks` tetap memindai seluruh berkas agar kebocoran kredensial tidak tersembunyi, tetapi selalu memakai `--redact` dan menyamarkan nama/path berkas sensitif menjadi `[SENSITIVE_FILE]` pada laporan.)*

## Koneksi Jaringan Keluar

Koneksi jaringan hanya terjadi saat pengguna secara eksplisit:
- Memindai target jaringan/web eksternal yang diotorisasi (non-offline).
- Memperbarui alat/template secara manual dengan perintah resmi masing-masing alat (mis. `nuclei -update-templates` atau `apt`).

Catatan jujur: aturan proyek lokal ANTXS tidak mengendalikan pemrosesan model atau telemetri internal milik penyedia IDE yang digunakan pengembang.
