#!/usr/bin/env bash
set -euo pipefail
umask 0022

# ANTXS Safe Local Installer (Virtual Environment)
# Tidak memodifikasi paket Python sistem dan tidak memasang paket apt otomatis.

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${ANTXS_VENV_DIR:-$PROJECT_ROOT/.venv}"
ISOLATED="false"
if [ "${1:-}" = "--isolated" ]; then
    ISOLATED="true"
fi

echo "=== ANTXS Local Installer ==="
echo "Direktori proyek : $PROJECT_ROOT"
echo "Virtualenv target: $VENV_DIR"
echo "Mode isolasi     : $ISOLATED"

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 tidak ditemukan." >&2
    exit 1
fi

PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "Python terdeteksi: $PY_VER"

if [ ! -d "$VENV_DIR" ]; then
    echo "[1/3] Membuat virtual environment..."
    if [ "$ISOLATED" = "true" ]; then
        python3 -m venv "$VENV_DIR"
    else
        python3 -m venv --system-site-packages "$VENV_DIR"
    fi
else
    echo "[1/3] Virtual environment sudah ada, menggunakan yang tersedia."
fi

echo "[2/3] Memasang ANTXS ke dalam virtual environment (tanpa menyentuh Python sistem)..."
if [ "$ISOLATED" = "true" ] && [ -n "${ANTXS_WHEEL_DIR:-}" ]; then
    "$VENV_DIR/bin/pip" install --no-index --find-links="$ANTXS_WHEEL_DIR" --no-build-isolation -e "$PROJECT_ROOT"
else
    "$VENV_DIR/bin/pip" install --no-build-isolation --no-deps -e "$PROJECT_ROOT"
fi

echo "[3/3] Memverifikasi instalasi..."
"$VENV_DIR/bin/antxs" version

echo ""
echo "Instalasi selesai!"
echo "Jalankan dengan: $VENV_DIR/bin/antxs doctor"
echo "Atau aktifkan venv: source $VENV_DIR/bin/activate && antxs doctor"
