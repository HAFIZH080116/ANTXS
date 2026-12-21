# Kontrol Keamanan Teknis ANTXS

Dokumen ini merangkum kontrol defensif yang diverifikasi oleh suite pengujian di `tests/security/`:

1. **Validasi Input & Scope (`antxs/security/scope.py`):** Menolak metakarakter shell, awalan `-`, URL dengan kredensial, skema selain `http`/`https`, IP metadata cloud (selalu diblokir), IP internal tanpa `--allow-internal`, dan redirect lintas domain.
2. **Isolasi Subprocess (`antxs/core/subprocess_runner.py`):** `shell=False` wajib, validasi tipe argumen & null byte, batas ukuran output 10 MiB per stream, timeout + terminasi process group (`SIGTERM` → `SIGKILL`), dan isolasi `HOME`/`XDG_*` ke direktori sementara.
3. **Redaksi Otomatis (`antxs/security/redaction.py`):** Menyamarkan header `Authorization`, nilai cookie, JWT, AWS key, token GitHub/GitLab/Slack, assignment password/api_key, private key PEM, dan userinfo URL sebelum disimpan/dicetak.
4. **Izin Penyimpanan Lokal (`antxs/security/permissions.py`):** Direktori data/log/laporan disetel `0700`; database SQLite, konfigurasi YAML, log, dan laporan disetel `0600`.
5. **Anti-XSS & Anti-Traversal:** Laporan HTML melakukan `html.escape()` penuh dan menyertakan CSP ketat; dashboard memakai `textContent` (tanpa `innerHTML`) dan pemeriksaan containment path pada `/reports/{scan_id}/{fmt}`.
