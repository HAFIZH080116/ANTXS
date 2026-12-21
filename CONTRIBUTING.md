# Panduan Kontribusi (CONTRIBUTING.md)

Terima kasih telah membantu menjaga kualitas ANTXS.

## Prinsip Kontribusi

1. **Prioritaskan keamanan & privasi:** Jangan tambahkan telemetri, upload otomatis, cloud AI API, atau `shell=True`.
2. **Jangan pernah meng-commit rahasia:** Gunakan `.env.example` dengan placeholder dummy jika diperlukan.
3. **Adapter independen:** Setiap alat eksternal wajib memiliki class turunan `ToolAdapter` sendiri di `src/antxs/adapters/<kategori>/`.
4. **Uji dengan fixture lokal:** Pengujian otomatis tidak boleh memindai target eksternal nyata.
5. **Kualitas kode:** Jalankan `pytest`, dan bila tersedia di venv pengembangan, jalankan `ruff check .`, `mypy src/`, serta `pip-audit`.
6. **Sinkronisasi dokumentasi:** Perbarui dokumen bahasa Indonesia terkait setiap kali menambahkan perintah atau adapter baru.
