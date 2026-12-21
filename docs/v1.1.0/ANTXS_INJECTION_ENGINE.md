# ANTXS Injection & Input Validation Engine (`antxs-injection-engine`)

Modul: [injection_engine.py](file:///home/kali/DEVELOPER/ANTXS/src/antxs/engines/injection_engine.py)

## Kemampuan Deteksi
1. **Analisis AST Python (`ast_python`):**
   - Konstruksi SQL dinamis (f-string, `+`, `%`, `.format()`) di `.execute()`, `.executemany()`, `.executescript()`, `.raw()`, `.text()`.
   - Sink eksekusi perintah OS (`os.system`, `os.popen`).
   - Indikator SSTI (`render_template_string`, `jinja2.Template` dengan argumen dinamis).
   - Deserialisasi tidak aman (`marshal.load`, `marshal.loads`, `shelve.open`).
2. **Analisis Pola Multi-Bahasa (`regex_pattern`):**
   - Konkatenasi SQL (JavaScript, TypeScript, PHP, Java, Go, Ruby).
   - Metode raw query ORM (`$queryRawUnsafe`, `.extra()`, `.raw()`, `sequelize.literal`, `RawSQL`).
   - Sink eksekusi perintah OS (`child_process.exec`, PHP `shell_exec`/`passthru`/`system`/`exec`/`popen`, Java `Runtime.getRuntime().exec`, Go `exec.Command("sh"|...)`).
   - Deserialisasi tidak aman (PHP `unserialize($...)`, Java `ObjectInputStream`, Ruby `Marshal.load`).
   - Kompilasi template dinamis (`Twig\Loader\ArrayLoader`, `nunjucks.renderString`, `ejs.render`).
3. **Analisis Error Respons HTTP Pasif (`passive_http`):**
   - Mendeteksi pesan error MySQL, PostgreSQL, SQLite, Oracle/MSSQL, dan sintaks template Jinja2/Twig/Freemarker pada respons pasif.

## Batasan Keamanan
- Mode default sepenuhnya **statis dan pasif**.
- Tidak ada payload SQLi, ekstraksi record database, enumerasi skema, query destruktif, time-delay DoS, atau eksekusi perintah OS.
- Seluruh temuan statis/error berstatus `potential`, bukan konfirmasi kerentanan yang dapat dieksploitasi.
