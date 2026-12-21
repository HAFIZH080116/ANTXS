# Panduan Instalasi ANTXS (Kali Linux)

## Prasyarat

- **OS:** Kali Linux Rolling (atau distribusi Linux berbasis Debian).
- **Python:** versi 3.11 atau lebih baru (terverifikasi pada Python 3.14.10).
- **Alat opsional:** Paket keamanan Kali seperti `nmap`, `httpx-toolkit`, `whatweb`, `nuclei`, `nikto`, `sslscan`, `testssl.sh`, `trivy`, `syft`, `gitleaks`, `lynis`, dan `zaproxy` akan terdeteksi otomatis jika sudah terpasang.

> **Penting:** ANTXS tidak memasang paket sistem secara otomatis dan tidak mengubah paket Python sistem.

## Instalasi Menggunakan Virtual Environment (Direkomendasikan)

```bash
bash scripts/install.sh
```

Skrip tersebut akan:
1. Membuat virtual environment di `.venv/` dengan akses paket sistem opsional bila diperlukan secara offline (`--system-site-packages` hanya jika pengguna memilih mode offline Kali), atau instalasi terisolasi standar.
2. Memasang ANTXS dalam mode editable/wheel ke dalam `.venv/`.
3. Menampilkan lokasi binary `.venv/bin/antxs` dan hasil pemeriksaan awal `antxs doctor`.

## Instalasi Manual

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[all]"
antxs doctor
```

## Pencopotan (Uninstall)

```bash
bash scripts/uninstall.sh
```

Secara default, data riwayat pemindaian dan laporan lokal **dipertahankan** kecuali Anda menghapusnya secara eksplisit.
