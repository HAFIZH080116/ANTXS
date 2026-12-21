# Arsitektur Sistem ANTXS

ANTXS menggunakan arsitektur modular berlapis agar setiap komponen dapat diganti atau diperluas tanpa menulis ulang inti aplikasi.

## Diagram Komponen

```text
CLI (Typer/Rich) / Local Dashboard (FastAPI 127.0.0.1)
                       │
                       ▼
                  ANTXSEngine
   ┌──────────┬────────┼────────┬──────────┬──────────┐
   │          │        │        │          │          │
Config    Database  Registry  Update   Reporter  Orchestrator
(YAML)    (SQLite)  (Detect)  Manager  (4 fmt)       │
                                            ┌────────┼────────┐
                                            ▼        ▼        ▼
                                        ScopeMgr  Built-in  ToolAdapter
                                        Privacy   Engines   Manager
                                        Redact    (5)       (28+ adapter)
                                            │        │        │
                                            └────────┼────────┘
                                                     ▼
                                     Finding Normalizer -> Deduplicator
                                       -> OWASP/CWE Mapper -> Risk Score
                                                     │
                                                     ▼
                                         SQLite Lokal + Laporan Lokal
```

## Modul Utama (`src/antxs/`)

| Direktori | Tanggung Jawab |
|---|---|
| `core/` | Model Pydantic, deteksi lingkungan Kali, exception terstruktur, logging berotasi JSON, subprocess runner aman (`shell=False`), orchestrator, dan fasad `ANTXSEngine`. |
| `security/` | `ScopeManager`, blocklist privasi file sensitif, redaksi otomatis, dan izin file `0600`/`0700`. |
| `config/` | Resolusi path lokal-first dan `ConfigurationManager` YAML. |
| `database/` | Persistensi SQLite lokal dengan WAL, parameterized query, dan CRUD temuan/riwayat/pembaruan. |
| `engines/` | 5 engine defensif murni Python (web pasif, TLS/X.509, DNS hygiene, API/JWT, kode & secret lokal). |
| `adapters/` | Kontrak `ToolAdapter`, `ToolRegistry`, `ToolAdapterManager`, dan adapter independen per kategori. |
| `intelligence/` | Katalog offline terversi OWASP Top 10:2025, ASVS 5.0.0, API Security Top 10:2023, dan pemetaan CWE. |
| `findings/` | Normalisasi, fingerprinting SHA-256, deduplikasi lintas alat, dan skor risiko deterministik. |
| `reporting/` | Generator laporan lokal HTML, JSON, SARIF 2.1.0, dan PDF. |
| `updates/` | Pemeriksa status pembaruan read-only, verifikator SHA-256, dan riwayat pembaruan. |
| `cli/` | Antarmuka CLI Typer/Rich dengan pesan kesalahan ringkas dan tabel berwarna. |
| `dashboard/` | Web dashboard lokal-only (FastAPI + vanilla JS/CSS tanpa CDN eksternal). |
