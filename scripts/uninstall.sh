#!/usr/bin/env bash
set -euo pipefail

# ANTXS Safe Local Uninstaller
# Mempertahankan data/ dan reports/ lokal secara default.

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${ANTXS_VENV_DIR:-$PROJECT_ROOT/.venv}"
PURGE="false"

if [ "${1:-}" = "--purge" ]; then
    PURGE="true"
fi

echo "=== ANTXS Local Uninstaller ==="

if [ -d "$VENV_DIR" ]; then
    echo "Menghapus virtual environment: $VENV_DIR"
    rm -rf "$VENV_DIR"
else
    echo "Virtual environment tidak ditemukan di $VENV_DIR (dilewati)."
fi

if [ "$PURGE" = "true" ]; then
    echo "PERINGATAN: --purge diaktifkan; menghapus runtime data/logs/reports lokal di workspace..."
    rm -rf "$PROJECT_ROOT/data/"* "$PROJECT_ROOT/reports/"*
    echo "Data lokal dibersihkan."
else
    echo "Data riwayat (data/) dan laporan (reports/) tetap dipertahankan."
    echo "Gunakan 'bash scripts/uninstall.sh --purge' hanya jika ingin menghapus seluruh data lokal."
fi

echo "Uninstall selesai tanpa memodifikasi sistem operasi."
