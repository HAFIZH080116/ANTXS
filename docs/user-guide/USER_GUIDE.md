# Panduan Pengguna ANTXS

Filosofi ANTXS adalah **Simple to Use. Powerful Under the Hood.**

## 1. Periksa Kesiapan Sistem

```bash
antxs doctor
```

Perintah ini menampilkan versi Kali Linux, Python, status virtualenv, jumlah alat siap pakai, alat yang dibatasi, dan lokasi penyimpanan lokal.

## 2. Lihat Daftar Alat

```bash
antxs tools
antxs tools --ready
antxs tools info httpx-toolkit
```

## 3. Jalankan Pemindaian

### Pemindaian Cepat (`quick` — default, dampak rendah)

```bash
antxs scan example.com
```

### Pemindaian Standar pada Proyek Lokal (Offline)

```bash
antxs scan ./aplikasi-saya --profile standard --offline
```

### Audit Spesifikasi OpenAPI / Swagger

```bash
antxs scan ./openapi.yaml
```

### Pemindaian Lokal Terotorisasi (Mis. Staging Internal)

```bash
antxs scan http://127.0.0.1:8000 --allow-internal --profile standard
```

### Pemindaian Mendalam (`deep` — Wajib Otorisasi)

```bash
antxs scan staging.example.org --profile deep --authorize --auth-ref TIKET-2026-01 --scope-file scope.yaml
```

## 4. Lihat & Ekspor Laporan

```bash
antxs report latest
antxs report export latest --format html,json,sarif,pdf
```

## 5. Tinjau Status Temuan

```bash
antxs finding show ANTXS-XXXXXXXXXXXX
antxs finding review ANTXS-XXXXXXXXXXXX --status confirmed --note "Terverifikasi tim appsec"
```

## 6. Gunakan Dashboard Web Lokal

```bash
antxs dashboard
```

Buka `http://127.0.0.1:8765` di browser lokal Anda. Dashboard hanya melayani koneksi dari mesin lokal dan tidak memuat aset eksternal.
