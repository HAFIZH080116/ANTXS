# ANTXS Advanced XSS Detection Engine (`antxs-xss-engine`)

Modul: [xss_engine.py](file:///home/kali/DEVELOPER/ANTXS/src/antxs/engines/xss_engine.py)

## Kemampuan Deteksi
1. **Analisis AST Python (`ast_python`):**
   - `Markup(<dinamis>)` / `markupsafe.Markup(<dinamis>)` yang melewati auto-escaping.
   - `jinja2.Environment()` tanpa `autoescape=True` / `select_autoescape`.
2. **Analisis Pola Multi-Bahasa (`regex_pattern`):**
   - DOM sink: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval()`, `new Function()`, `setTimeout("...")`.
   - Framework: React `dangerouslySetInnerHTML`, Vue `v-html`, Angular `bypassSecurityTrust*`, Jinja2 `|safe`/`autoescape=False`, Ruby `.html_safe`/`raw()`.
   - PHP output langsung: `echo`/`print` atas `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`.
   - Indikator stored/client persistence (`localStorage`/`sessionStorage`).
3. **Inspeksi HTML Pasif (`passive_http`):**
   - Atribut event handler inline (`onclick`, `onerror`, `onload`, dll.).
   - Blok `<script>` inline tanpa nonce saat CSP tidak tersedia.
   - Referensi DOM sink (`innerHTML`, `document.write(`) pada skrip inline.
4. **Refleksi Marker Aman Berizin (`safe_marker_reflection`):**
   - **Hanya aktif** jika `authorize_active=True`, `offline=False`, dan profil adalah `ADVANCED` atau `DEEP`.
   - Mengirim marker alfanumerik acak tak berbahaya (`antxsref<hex10>`) saja pada maksimal 5 parameter query dalam scope.
   - Mengklasifikasikan konteks pantulan (`script_context`, `html_attribute`, `html_tag_context`, `encoded_context`, `html_text_context`).

## Batasan Keamanan & Kejujuran Hasil
- Tidak pernah mengirim payload `<script>`, `alert()`, event handler, maupun JavaScript pencuri cookie.
- Tidak pernah menyimpan konten persisten ke aplikasi/database target.
- **Pantulan teks biasa atau pola statis tidak pernah ditandai `confirmed`**; seluruh temuan dicatat sebagai `potential` atau `informational`.
