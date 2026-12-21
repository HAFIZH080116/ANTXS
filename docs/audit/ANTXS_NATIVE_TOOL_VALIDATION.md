# Laporan Validasi Alat Native Kali Linux — ANTXS v1.0.1 (Evaluasi v1.0.2)

- **Tanggal Asesmen:** 2026-12-22
- **Tujuan:** Memvalidasi integrasi Nmap, Nuclei, Lynis, dan adapter eksternal lain di lingkungan aktual tanpa melewati pembatasan sandbox.
- **Metodologi:** Probe binary/versi aman (`stdin=/dev/null`, `HOME` terisolasi), `nmap -sV 127.0.0.1`, inspeksi direktori template Nuclei, eksekusi lokal `gitleaks`/`trivy`/`syft` pada `tests/fixtures/`, serta uji parser fixture.

## Hasil Validasi Alat Utama

| Alat | Perintah Uji | Hasil Aktual | Status Akhir |
|---|---|---|---|
| **Nmap** | `nmap --version` & `nmap -sV 127.0.0.1` | Exit `126`: `/usr/bin/nmap: 8: exec: /usr/lib/nmap/nmap: Operation not permitted`; `dpkg` mencatat `7.993+dfsg-1kali1`. | **RESTRICTED / BLOCKED** (sandbox) |
| **Nuclei** | `nuclei -version` & cek direktori template | Binary `v3.11.1` berjalan dengan `HOME` terisolasi; `/usr/share/nuclei-templates`, `/root/nuclei-templates`, `/home/kali/nuclei-templates`, `/home/kali/.local/nuclei-templates` tidak ada. | **BLOCKED (templates missing)** |
| **Lynis** | `lynis --version < /dev/null` | Versi `3.1.7` terbaca; peringatan keamanan ownership `nobody (UID 65534)` pada `/usr/share/lynis/include/functions`. Audit host penuh tidak dijalankan di sandbox. | **NOT_TESTED** (host audit) |
| **Gitleaks** | `antxs scan tests/fixtures --profile standard --offline --tools gitleaks` | `status=ok`, `0.053s`, `version_placeholder` (`dpkg`: `8.26.0-1+b1`). | **VERSION_PLACEHOLDER** (integrasi lokal OK) |
| **Trivy** | `antxs scan tests/fixtures --profile standard --offline --tools trivy` | `status=ok`, `0.103s`, `version_placeholder` (`dpkg`: `0.76.0-0kali1`). | **VERSION_PLACEHOLDER** (integrasi lokal OK) |
| **Syft** | `antxs scan tests/fixtures --profile standard --offline --tools syft` | `status=ok`, `0.808s`, `version_placeholder` (`dpkg`: `1.54.1+ds-0kali1`). | **VERSION_PLACEHOLDER** (integrasi lokal OK) |
| **OWASP ZAP** | `zaproxy -version` | Log4j `UnknownHostException` di sandbox; mapping paket `apt:zaproxy` (`2.17.0-0kali1`). | **VERSION_UNAVAILABLE** |
| **testssl** | `testssl --version` | Versi `3.2.4` terverifikasi (strip ANSI aktif); mapping `apt:testssl.sh`. | **READY** (scan eksternal `NOT_TESTED`) |
| **npm-audit / composer-audit** | `antxs update check --json` | `npm 12.2.0` (`apt:npm`, subcmd `audit`); `composer 2.11.1` (`apt:composer`, subcmd `audit`). | **READY** |
| **whatweb, httpx-toolkit, katana, dnsx, subfinder, wafw00f, nikto, sslscan** | `antxs doctor` & `test_adapters.py` | Binary tersedia, parser fixture lulus; pemindaian target publik `NOT_TESTED`. | **READY** (offline parser teruji) |
| **bandit, semgrep, gosec, brakeman, osv-scanner, grype, pip-audit, checkov, kubescape, kube-bench** | `antxs doctor` | Binary tidak terpasang; mapping paket terverifikasi (non-APT tidak diberi perintah `apt` palsu). | **MISSING** |
| **sqlmap, commix, dalfox, xsstrike, ffuf, feroxbuster, gobuster, masscan, rustscan, naabu, amass** | Kebijakan registry | Sengaja dikecualikan dari eksekusi otomatis. | **EXCLUDED_POLICY** |
| **prowler, schemathesis, ext-*** | Kebijakan registry | Antarmuka ekstensi modular. | **EXTENDED_STUB** |

## Catatan Penting
- Tidak ada template Nuclei atau paket eksternal yang diunduh otomatis tanpa persetujuan pengguna.
- Pengujian aktif `nmap` native perlu dijalankan ulang langsung di terminal Kali Linux dual-boot (non-sandbox) terhadap `127.0.0.1` atau lab terkendali.
