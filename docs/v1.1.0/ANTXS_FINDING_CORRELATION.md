# Engine Korelasi Temuan & Prioritisasi Risiko ANTXS v1.1.0

Modul:
- [correlation.py](file:///home/kali/DEVELOPER/ANTXS/src/antxs/findings/correlation.py)
- [risk.py](file:///home/kali/DEVELOPER/ANTXS/src/antxs/findings/risk.py)

## Tujuan
Menghubungkan temuan individual yang saling memperkuat menjadi rantai risiko kontekstual yang transparan, tanpa menghapus bukti asli maupun melebih-lebihkan keterbuktian eksploitasi.

## Aturan Korelasi Aktif
| Rule ID | Kombinasi Risiko | Tingkat Gabungan |
|---|---|---|
| `xss_cookie_exposure` | Indikator XSS + Cookie tanpa `HttpOnly` | `ELEVATED` |
| `api_auth_exposure` | Celah autentikasi API + endpoint admin/mutating/skema respons sensitif | `HIGH` |
| `csrf_samesite_chain` | Risiko CSRF form/konfigurasi + `SameSite` lemah/hilang | `ELEVATED` |
| `auth_session_weakness` | Kelemahan JWT/auth + konfigurasi sesi/cookie `Secure` lemah | `HIGH` |
| `ssrf_metadata_risk` | Panggilan HTTP keluar dinamis (SSRF) + referensi metadata cloud | `HIGH` |
| `injection_error_disclosure` | Indikator SQL/SSTI + pengungkapan error database/template | `ELEVATED` |

## Perhitungan Skor Risiko Lokal (`calculate_risk_score`)
- Skor dasar menggunakan `cvss_score` asli bila tersedia, atau bobot tingkat keparahan lokal jika `cvss_score` kosong (**tidak pernah memalsukan nilai CVSS**).
- Dikalikan faktor kepercayaan (`HIGH: 1.0`, `MEDIUM: 0.9`, `LOW: 0.75`) dan `asset_importance` (default `1.0`, dibatasi `0.5–1.5`).
- Bonus transparan: KEV (`+1.0`), EPSS ≥ 0.5 (`+0.5`), koroborasi ≥ 2 tool (`+0.3`), dan `correlation_bonus` (`+0.4` untuk temuan non-informational yang tergabung dalam grup korelasi).
- Eksposur internal mengurangi skor sebesar `0.5` (minimum `0.5` untuk non-informational).

## Peringatan Kejujuran
Setiap grup korelasi menyertakan disclaimer eksplisit: *"Korelasi menunjukkan hubungan risiko kontekstual antar-temuan dan BUKAN bukti eksploitasi otomatis."*
