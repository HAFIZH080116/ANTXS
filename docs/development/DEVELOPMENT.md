# Panduan Pengembangan ANTXS

## Menyiapkan Lingkungan Lokal

```bash
python3 -m venv .venv --system-site-packages
source .venv/bin/activate
pip install --no-build-isolation --no-deps -e .
```

## Menjalankan Pengujian

```bash
pytest -v
```

Jika `ruff`, `mypy`, dan `pip-audit` terpasang di virtual environment pengembangan:

```bash
ruff check .
mypy src/
pip-audit
```

## Membangun Artefak Rilis Lokal

```bash
bash scripts/build_release.sh
```

Artefak dibuat secara lokal di `release-artifacts/` (tidak diunggah ke mana pun).
