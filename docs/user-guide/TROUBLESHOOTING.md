# Pemecahan Masalah (Troubleshooting)

| Gejala | Penyebab Umum | Solusi |
|---|---|---|
| `httpx-toolkit` berstatus `MISSING` | Paket Kali belum terpasang (berbeda dari Python `httpx`). | Jalankan `sudo apt install httpx-toolkit` dengan persetujuan Anda. |
| `nmap` berstatus `RESTRICTED` | Dijalankan di sandbox/container tanpa izin raw socket/wrapper. | Pada Kali Linux native, periksa izin `/usr/lib/nmap/nmap`. ANTXS menggunakan `-sT` (TCP connect) non-root. |
| `Target internal/loopback diblokir` | Pengaman SSRF/scope default memblokir localhost & RFC1918. | Tambahkan `--allow-internal` hanya untuk target lokal yang Anda otorisasi. |
| `Profil DEEP SCAN memerlukan otorisasi` | Pengaman eksekusi mendalam aktif. | Tambahkan `--authorize` dan `--auth-ref <nomor-tiket>` jika target resmi diizinkan. |
| Laporan PDF gagal dibuat | Library opsional `reportlab` belum terpasang. | Gunakan `--format html,json,sarif` atau pasang `pip install 'antxs[pdf]'` di venv. |
| Dashboard menolak `--host 0.0.0.0` | Pembatasan keamanan local-first. | Gunakan `--host 127.0.0.1` (default). |
| Probe `zaproxy` lambat / timeout | Startup JVM membutuhkan memori/resolusi hostname lokal. | Normal pada mesin berbatas sumber daya; gunakan engine bawaan/Nuclei atau jalankan ZAP secara terpisah. |
