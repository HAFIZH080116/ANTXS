# Panduan Integrasi Alat Keamanan

## Status Deteksi Alat

- `BUILTIN`: Engine Python bawaan ANTXS (selalu tersedia offline).
- `AVAILABLE`: Binary eksternal ditemukan dan lolos probe versi aman.
- `RESTRICTED`: Binary terpasang tetapi eksekusi dibatasi oleh izin/sandbox atau timeout.
- `WRONG_BINARY`: Nama binary bertabrakan dengan program berbeda (mis. `/usr/bin/httpx` milik Python berbeda dari `httpx-toolkit` ProjectDiscovery).
- `MISSING`: Alat belum terpasang; ANTXS melewatinya dengan aman tanpa crash.
- `EXCLUDED_POLICY`: Alat aktif/intrusif yang sengaja dikecualikan dari eksekusi otomatis demi keamanan (`sqlmap`, `commix`, `dalfox`, `xsstrike`, `ffuf`, `feroxbuster`, `gobuster`, `masscan`, `rustscan`, `naabu`, `amass`).
- `EXTENDED_STUB`: Slot ekstensi modular untuk pengembangan berikutnya (mobile, wireless, forensics, reverse engineering, malware analysis, password policy audit, prowler, schemathesis).

## Catatan Khusus Kali Linux

- Gunakan **`httpx-toolkit`** (bukan `httpx` yang merupakan CLI library Python).
- Alat ProjectDiscovery (`nuclei`, `katana`, `subfinder`, `httpx-toolkit`, `dnsx`) dijalankan ANTXS dengan direktori `HOME`/`XDG_CONFIG_HOME` terisolasi agar tidak mengotori konfigurasi pengguna maupun gagal pada filesystem read-only.
- **`gitleaks`** selalu dipanggil dengan `--redact` agar nilai rahasia tidak pernah ditulis ke disk.
- **`semgrep`** selalu dipanggil dengan `--metrics=off` agar tidak mengirim telemetri.
- **`nuclei`** selalu mengecualikan tag `dos,brute-force,fuzz,intrusive,exploit,sqli,rce`.

## Menambahkan Adapter Baru

Buat subclass `ToolAdapter` dari `antxs.adapters.base`, implementasikan `metadata`, `build_command()` (mengembalikan `list[str]` untuk `shell=False`), dan `parse_output()`, lalu daftarkan pada `ToolRegistry.register_adapter()`.
