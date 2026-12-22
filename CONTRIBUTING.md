# Panduan Kontribusi (CONTRIBUTING.md)

Terima kasih telah membantu menjaga kualitas ANTXS.

## Prinsip Kontribusi

1. **Prioritaskan keamanan & privasi:** Jangan tambahkan telemetri, upload otomatis, cloud AI API, atau `shell=True`.
2. **Jangan pernah meng-commit rahasia:** Gunakan `.env.example` dengan placeholder dummy jika diperlukan.
3. **Adapter independen:** Setiap alat eksternal wajib memiliki class turunan `ToolAdapter` sendiri di `src/antxs/adapters/<kategori>/`.
4. **Uji dengan fixture lokal:** Pengujian otomatis tidak boleh memindai target eksternal nyata.
5. **Kualitas kode:** Jalankan `pytest`, dan bila tersedia di venv pengembangan, jalankan `mypy src/antxs/`, `ruff format --check src/ tests/`, `ruff check --ignore=E501 src/ tests/`, `bandit -r src/antxs/`, serta `gitleaks detect --source . --config .gitleaks.toml --redact`.
6. **Sinkronisasi dokumentasi:** Perbarui dokumen bahasa Indonesia terkait setiap kali menambahkan perintah atau adapter baru.

## Alur Kerja Pull Request (Branch & CI)

1. Mulai dari branch `main` terbaru yang sudah tersinkronisasi.
2. Buat branch khusus untuk pekerjaan Anda.
3. Implementasikan perubahan minimal dan terukur.
4. Jalankan pengujian dan pemeriksaan statis secara lokal.
5. Push branch fitur tersebut ke remote `origin`.
6. Buka Pull Request yang menargetkan `main`.
7. Tunggu seluruh job GitHub Actions CI (`test`, `static-analysis`, `secret-scan`, `package-build`) selesai.
8. Tinjau seluruh file yang berubah melalui diff Pull Request.
9. Lakukan merge secara **manual** hanya setelah seluruh job CI lulus dan review selesai.
10. Sinkronkan kembali branch `main` lokal Anda setelah merge.

### Konvensi Penamaan Branch

- `feature/` — fitur atau engine baru
- `fix/` — perbaikan bug
- `security/` — peningkatan keamanan
- `docs/` — dokumentasi
- `ci/` — konfigurasi Continuous Integration
- `chore/` — pemeliharaan dan hygiene repositori

## Kebijakan Branch Protection & Catatan Runner CI

- Proyek ANTXS diarahkan untuk menjadi repositori **Open Source Public**.
- Paket **GitHub Free** mendukung *branch protection* / *rulesets* dan *required status checks* untuk repositori **publik**.
- Meski demikian, penegakan otomatis baru berlaku setelah *ruleset* atau aturan *branch protection* benar-benar dikonfigurasi di GitHub. Sebelum aturan tersebut aktif, peninjauan diff PR dan pemeriksaan kelulusan seluruh job CI (`test`, `static-analysis`, `secret-scan`, `package-build`) tetap dilakukan secara **manual** sebelum merge.
- Workflow CI berjalan pada GitHub-hosted runner sehingga kode yang diperiksa dieksekusi di infrastruktur GitHub selama job berlangsung. Jangan menyimpan token pribadi atau mengunggah artefak rilis maupun laporan pemindaian yang tidak diperlukan dari CI.
