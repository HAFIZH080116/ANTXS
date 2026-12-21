# Referensi Perintah ANTXS

Setiap perintah mengikuti struktur sederhana:

**`command` → `subcommand` → `option/flag` → `argument`**

| Perintah | Subcommand | Option / Flag | Argument | Keterangan |
|---|---|---|---|---|
| `antxs` | - | - | - | Menampilkan banner dan ringkasan perintah utama. |
| `antxs` | `version` | - | - | Menampilkan versi ANTXS. |
| `antxs` | `doctor` | `--json` | - | Memeriksa Kali Linux, Python, venv, dan status seluruh alat. |
| `antxs` | `tools` | `--ready`, `--json` | - | Menampilkan daftar engine & adapter keamanan. |
| `antxs` | `tools info` | - | `<nama_alat>` | Menampilkan detail sumber resmi, lisensi, dan status satu alat. |
| `antxs` | `scan` | `--profile`, `--scope-file`, `--authorize`, `--auth-ref`, `--format`, `--tools`, `--timeout`, `--tool-timeout`, `--rate-limit`, `--allow-internal`, `--offline`, `--no-report`, `--json` | `<target>` | Menjalankan asesmen keamanan sesuai profil (`quick`, `standard`, `deep`). |
| `antxs` | `report latest` | `--json` | - | Menampilkan ringkasan laporan pemindaian terbaru. |
| `antxs` | `report show` | - | `<scan_id>` | Menampilkan laporan berdasarkan Scan ID atau `latest`. |
| `antxs` | `report export` | `--format` | `<scan_id>` | Mengekspor ulang laporan ke `html`, `json`, `sarif`, atau `pdf`. |
| `antxs` | `history` | `--limit` | - | Menampilkan daftar riwayat pemindaian lokal. |
| `antxs` | `history delete` | `--confirm` | `<scan_id>` | Menghapus satu riwayat pemindaian lokal. |
| `antxs` | `finding show` | - | `<finding_id>` | Menampilkan detail satu temuan keamanan. |
| `antxs` | `finding review` | `--status`, `--note` | `<finding_id>` | Memperbarui status verifikasi/remediasi temuan. |
| `antxs` | `update check` | `--json` | - | Cek versi lokal aplikasi, template, dan alat (read-only). |
| `antxs` | `update history` | - | - | Menampilkan riwayat pemeriksaan pembaruan. |
| `antxs` | `config init` | - | - | Membuat file `config.yaml` default lokal (izin `0600`). |
| `antxs` | `config show` | - | - | Menampilkan konfigurasi aktif saat ini. |
| `antxs` | `scope validate` | `--scope-file`, `--allow-internal` | `<target>` | Memvalidasi format dan kebijakan scope target. |
| `antxs` | `dashboard` | `--host`, `--port` | - | Menjalankan dashboard web lokal (dibatasi ke loopback). |
