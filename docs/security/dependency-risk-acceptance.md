# Temporary Dependency Risk Acceptance — `CVE-2026-137940` (`pillow 13.0.0`)

**Status:** `ACTIVE — TEMPORARY EXCEPTION`
**Tanggal Disusun:** `2026-12-23`
**Batas Kedaluwarsa:** **`2027-01-07`** (UTC, inklusif; setelah tanggal ini CI **wajib FAIL**)
**Status CI Saat Aktif:** **`PASS WITH TEMPORARY RISK EXCEPTION`** *(bukan status vulnerability-free)*

---

## 1. Identitas Advisory & Paket

| Atribut | Nilai |
|---|---|
| **CVE** | `CVE-2026-137940` |
| **GitHub Advisory** | [`GHSA-rr9w-vmjp-9cg9`](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) |
| **Paket & Versi** | `pillow == 13.0.0` |
| **Severity Advisory** | `MEDIUM` (integer overflow / hardware divide exception) |
| **Rentang Rentan Resmi** | `<= 13.0.0` |
| **First Patched Version (PyPI / GHSA)** | `null` (belum ada rilis patch di PyPI per `2026-12-23`; rilis terbaru PyPI tetap `13.0.0`, diunggah `2026-10-16T22:15:24Z`) |
| **Upstream Fix** | [`python-pillow/Pillow#10641`](https://github.com/python-pillow/Pillow/pull/10641) (*merged* `2026-11-27`, commit `f1d7ae17507a9131ee5f7599dd045a6ef4d40e08`) |

## 2. Parent Dependency & Grafik Dependensi

- `pillow` **bukan** dependensi langsung inti ANTXS.
- Jalur masuk (terverifikasi dari log instalasi GitHub Actions run `50979687497`, job `static-analysis`):
  ```text
  antxs[pdf] / antxs[all]
    └── reportlab>=4.1.0  (CI memasang reportlab 5.1.3)
          └── pillow>=13.0.0  (CI memasang pillow 13.0.0)
  ```
- Downgrade ke Pillow `12.x` **tidak menyelesaikan** kerentanan karena rentang rentan resmi mencakup `<= 13.0.0` dan `reportlab 5.1.3` mewajibkan `pillow>=13.0.0`.

## 3. Dampak Keamanan Sebenarnya

Advisory `GHSA-rr9w-vmjp-9cg9` / `CVE-2026-137940` menjelaskan bug *integer overflow* pada operasi pembagian dan modulo integer (`DIV_I` dan `MOD_I`) di modul `PIL.ImageMath` (`_imagingmath`), ketika nilai `INT32_MIN` dibagi/dimodulo `-1` sehingga memicu *hardware exception* / *crash* (DoS lokal). Pemicuan memerlukan aplikasi memproses citra mode `I` (32-bit signed integer, mis. TIFF khusus) melalui `PIL.ImageMath`.

## 4. Hasil Audit Reachability (Per `2026-12-23`)

1. **Audit statis `src/antxs/`:** `0` kemunculan `ImageMath`, `_imagingmath`, `lambda_eval`, `from PIL`, `import PIL`, `pillow`, `importlib.import_module`, maupun `__import__`.
2. **Audit statis `reportlab` lokal (`5.1.0`):** `0` kemunculan `ImageMath`, `_imagingmath`, `lambda_eval`, atau `ImageMath.eval`. Referensi `PIL` di `reportlab` hanya `PIL.Image` (`lib/utils.py`, `graphics/renderPM.py`) dan `PIL.ImageChops` (`graphics/renderPM.py`). *(CI memasang `reportlab 5.1.3`; wrapper CI memeriksa direktori `reportlab` terpasang secara dinamis di setiap eksekusi.)*
3. **Audit runtime `generate_pdf_report()`:** pemanggilan pembuatan laporan PDF hanya memuat `PIL`, `PIL.Image`, `PIL._imaging`, dkk. melalui `reportlab.lib.utils`, dan **tidak** memuat `PIL.ImageMath` maupun `PIL._imagingmath` (`IMAGEMATH_LOADED: False`).
4. **Input PDF ANTXS:** `src/antxs/reporting/pdf_report.py` hanya merender teks dan tabel yang sudah di-escape dengan `html.escape()` — tidak memproses file TIFF maupun gambar tidak tepercaya dari target pemindaian.

## 5. Alasan Penerimaan Risiko Sementara

- Tidak ada rilis `pillow` bertambal di PyPI per `2026-12-23` (opsi upgrade resmi belum tersedia).
- Menghapus/mengganti backend PDF ReportLab tanpa pengujian penuh berisiko merusak fitur ekspor PDF resmi v1.1.0.
- Jalur rentan (`ImageMath` / `_imagingmath`) tidak terjangkau oleh kode ANTXS maupun `reportlab` saat membuat laporan PDF, dan dijaga secara otomatis oleh wrapper CI + *regression test*.

## 6. Mekanisme Penegakan Teknis di CI

- Workflow `.github/workflows/ci.yml` menjalankan `python scripts/check_pip_audit_policy.py` **tanpa** `--ignore-vuln`, **tanpa** `continue-on-error`, dan **tanpa** `|| true`.
- Output JSON asli `pip-audit` tetap ditampilkan apa adanya di log CI.
- Wrapper hanya mengembalikan `PASS WITH TEMPORARY RISK EXCEPTION` bila **seluruh** kondisi berikut terpenuhi bersamaan:
  1. Tanggal UTC `<= 2027-01-07`.
  2. Tepat **1** kerentanan ditemukan di seluruh lingkungan.
  3. Paket tepat `pillow`, versi tepat `13.0.0`, advisory tepat `CVE-2026-137940` (atau `GHSA-rr9w-vmjp-9cg9` dengan alias `CVE-2026-137940`).
  4. `fix_versions` kosong (jika patch PyPI sudah terbit, CI langsung **FAIL** agar upgrade segera dilakukan).
  5. `pillow` hanya ditarik oleh `reportlab` (bukan parent baru).
  6. Audit reachability statis `src/antxs/` dan `reportlab` tidak menemukan `ImageMath` / `_imagingmath` / `lambda_eval`.

## 7. Kondisi Pencabutan Exception (Wajib Segera Ditinjau)

Exception ini **wajib dicabut** dan diganti upgrade + penghapusan pengecualian apabila salah satu kondisi berikut terjadi:

- Rilis Pillow bertambal (yang memuat PR `#10641`) tersedia di PyPI / kolom `fix_versions` terisi.
- Tanggal melewati **`2027-01-07`** (UTC).
- Versi `pillow` berubah dari `13.0.0`.
- Muncul dependensi lain selain `reportlab` yang menarik `pillow`.
- Muncul penggunaan `PIL.ImageMath`, `ImageMath.eval`, `ImageMath.lambda_eval`, atau `_imagingmath` di ANTXS atau versi baru `reportlab`.
- Muncul temuan kerentanan lain pada `pillow` atau paket mana pun.

## 8. Referensi

- GitHub Security Advisory: https://github.com/advisories/GHSA-rr9w-vmjp-9cg9
- Upstream Fix PR: https://github.com/python-pillow/Pillow/pull/10641 (`f1d7ae17507a9131ee5f7599dd045a6ef4d40e08`)
- Policy Wrapper: `scripts/check_pip_audit_policy.py`
- Regression Tests: `tests/security/test_pip_audit_policy.py`
