# Matriks Kompatibilitas Alat Eksternal ANTXS v1.0.1

- **Tanggal Asesmen:** 2026-12-22
- **Metode:** `antxs update check --json`, `dpkg-query`, `dpkg -S`, uji parser fixture (`tests/unit/test_adapters.py`), serta eksekusi lokal aman pada `tests/fixtures/`.

| Komponen | Executable / Subcmd | Paket (Mgr) | Versi Binary | Versi Paket OS | Status v1.0.1 | Catatan Aktual |
|---|---|---|---|---|---|---|
| `nmap` | `nmap` | `apt:nmap` | `None` | `7.993+dfsg-1kali1` | `RESTRICTED` | Sandbox memblokir `/usr/lib/nmap/nmap: Operation not permitted`. Parser XML lulus uji fixture; uji native diblokir sandbox. |
| `whatweb` | `whatweb` | `apt:whatweb` | `0.6.4` | `0.6.4-1` | `READY` | Versi terverifikasi; parser JSON lulus uji fixture; scan jaringan eksternal `NOT_TESTED`. |
| `httpx-toolkit` | `httpx-toolkit` | `apt:httpx-toolkit` | `1.9.0` | `1.9.0-0kali2` | `READY` | Terpisah dari CLI Python `/usr/bin/httpx`; parser JSONL lulus uji. |
| `katana`, `dnsx`, `subfinder`, `wafw00f`, `nikto`, `sslscan` | sesuai binary | `apt:*` | terverifikasi | terpasang | `READY` | Binary tersedia; scan target eksternal `NOT_TESTED` (aturan keamanan). |
| `testssl` | `testssl` | `apt:testssl.sh` | `3.2.4` | `3.2.4+dfsg-2` | `READY` | Fix strip ANSI mencegah salah baca `OpenSSL 3.6.5`. |
| `nuclei` | `nuclei` | `apt:nuclei` | `3.11.1` | `3.11.1-0kali1` | `NOT_TESTED` (templates missing) | Engine terpasang; direktori template lokal tidak ditemukan (`templates_missing`). Template intrusif/DoS/exploit dikecualikan. |
| `owasp-zap` | `zaproxy` | `apt:zaproxy` | `None` | `2.17.0-0kali1` | `VERSION_UNAVAILABLE` | Log4j `UnknownHostException` pada sandbox; mapping paket benar ke `zaproxy`. |
| `gitleaks` | `gitleaks detect` | `apt:gitleaks` | `None` | `8.26.0-1+b1` | `VERSION_PLACEHOLDER` (eksekusi lokal `ok`) | Self-report `version is set by build process`. Dieksekusi aman pada `tests/fixtures` (`0.053s`, `ok`). |
| `trivy` | `trivy fs` | `apt:trivy` | `None` | `0.76.0-0kali1` | `VERSION_PLACEHOLDER` (eksekusi lokal `ok`) | Self-report `Version: dev`. Dieksekusi aman `--offline-scan` pada `tests/fixtures` (`0.103s`, `ok`). |
| `syft` | `syft scan` | `apt:syft` | `None` | `1.54.1+ds-0kali1` | `VERSION_PLACEHOLDER` (eksekusi lokal `ok`) | Self-report `Version: [not provided]` (tidak lagi salah membaca `go1.27.1`). Dieksekusi pada `tests/fixtures` (`0.808s`, `ok`). |
| `npm-audit` | `npm audit` | `apt:npm` | `12.2.0` | `12.2.0+ds1-1` | `READY` | Rekomendasi upgrade diarahkan ke `npm`, bukan `npm-audit`. |
| `composer-audit` | `composer audit` | `apt:composer` | `2.11.1` | `2.11.1-1` | `READY` | Rekomendasi upgrade diarahkan ke `composer`, bukan `composer-audit`. |
| `lynis` | `lynis audit system` | `apt:lynis` | `3.1.7` | `3.1.7-1` | `NOT_TESTED` (full host audit) | Parser laporan lulus uji fixture; audit host penuh dilewati karena peringatan kepemilikan sandbox `nobody`. |
| `semgrep`, `pip-audit`, `checkov` | sesuai binary | `pipx:*` | - | - | `MISSING` | Tidak ada rekomendasi `apt` palsu. |
| `brakeman` | `brakeman` | `gem:brakeman` | - | - | `MISSING` | Mapping `gem update brakeman`. |
| `gosec`, `osv-scanner`, `grype`, `kubescape`, `kube-bench` | sesuai binary | `github_release:*` | - | - | `MISSING` | Diarahkan ke rilis resmi GitHub (tanpa perintah `apt` palsu). |
| `bandit` | `bandit` | `apt:bandit` | - | - | `MISSING` | Parser JSON lulus uji fixture. |
| `sqlmap`, `commix`, `dalfox`, `xsstrike`, `ffuf`, `feroxbuster`, `gobuster`, `masscan`, `rustscan`, `naabu`, `amass` | - | - | - | - | `EXCLUDED_POLICY` | Sengaja dikecualikan dari eksekusi otomatis. |
| `prowler`, `schemathesis`, `ext-*` | - | - | - | - | `EXTENDED_STUB` | Titik ekstensi modular siap pakai. |
