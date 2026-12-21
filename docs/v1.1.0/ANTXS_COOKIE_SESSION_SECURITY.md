# Keamanan Cookie & Sesi ANTXS v1.1.0

Modul:
- [cookie_engine.py](file:///home/kali/DEVELOPER/ANTXS/src/antxs/engines/cookie_engine.py)
- [session_engine.py](file:///home/kali/DEVELOPER/ANTXS/src/antxs/engines/session_engine.py)

## Cookie Security Engine (`antxs-cookie-engine`)
Memeriksa setiap header `Set-Cookie` secara independen menggunakan `parse_set_cookie()` yang **langsung membuang nilai cookie** sehingga nilai asli tidak pernah disimpan di memori, log, terminal, maupun laporan:
- Atribut `Secure` pada HTTPS (prioritas lebih tinggi untuk cookie mirip sesi).
- Atribut `HttpOnly` (dengan catatan kontekstual bahwa absennya `HttpOnly` bukan eksploitasi tanpa XSS).
- Atribut `SameSite` (hilang atau `SameSite=None` tanpa `Secure`).
- Validasi prefix `__Host-` (`Secure`, `Path=/`, tanpa `Domain`) dan `__Secure-` (`Secure`).
- Cakupan `Domain` terlalu luas (mis. `.example.test`).
- Duplikasi nama cookie dalam satu respons.
- Masa berlaku cookie sesi terlalu panjang (> 365 hari via `Max-Age` atau `Expires`).
- Kebocoran identifier mirip sesi di URL query string (`PHPSESSID`, `JSESSIONID`, `sid`, dll.).

## Session Security Engine (`antxs-session-engine`)
- **Pasif HTTP:** Memeriksa ketiadaan `Cache-Control: no-store` atau `private` pada respons yang menetapkan cookie sesi.
- **Statis Kode Sumber:** Memeriksa konfigurasi seperti `SESSION_COOKIE_SECURE = False`, `SESSION_COOKIE_HTTPONLY = False`, `SameSite`, dan indikator siklus hidup/rotasi sesi.
- Menyediakan struktur `SyntheticAccountConfig` (hanya referensi nama environment variable, bukan nilai kredensial) untuk pengujian staging lokal tanpa menyimpan atau mencetak token sesi nyata.
