#!/usr/bin/env bash
set -euo pipefail
umask 0022

# ANTXS Local Release Builder
# Membangun wheel, source distribution, paket Debian (.deb), SBOM, SHA256SUMS, dan Release Notes.
# Menyimpan setiap versi di release-artifacts/v<VERSION>/ agar rilis sebelumnya selalu terjaga.
# TIDAK mengunggah atau memublikasikan apa pun ke internet.

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(python3 -c 'import sys; sys.path.insert(0, "src"); from antxs import __version__; print(__version__)')"
OUT_DIR="$PROJECT_ROOT/release-artifacts/v$VERSION"

echo "=== ANTXS Local Release Build v$VERSION ==="
if [ -d "$OUT_DIR" ] && [ "${ANTXS_ALLOW_REBUILD:-0}" != "1" ]; then
    echo "ERROR: Direktori rilis sudah ada: $OUT_DIR (set ANTXS_ALLOW_REBUILD=1 jika ingin membangun ulang versi ini)." >&2
    exit 1
fi
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"
chmod 0755 "$PROJECT_ROOT/release-artifacts" "$OUT_DIR"

echo "[1/5] Membangun Python wheel & source distribution (offline, setuptools)..."
# Use pip wheel (--no-build-isolation --no-deps) + clean privacy-filtered sdist tarball
python3 -m pip wheel --no-build-isolation --no-deps --wheel-dir "$OUT_DIR" "$PROJECT_ROOT"

python3 - <<PY
import pathlib, tarfile
root = pathlib.Path("$PROJECT_ROOT")
out = pathlib.Path("$OUT_DIR")
version = "$VERSION"
sdist_path = out / f"antxs-{version}.tar.gz"
include_roots = [
    "src", "tests", "docs", "scripts", "packaging",
    "pyproject.toml", "README.md", "SECURITY.md", "PRIVACY.md",
    "CHANGELOG.md", "CONTRIBUTING.md", "LICENSE", ".env.example", ".gitignore",
]
def skip(p: pathlib.Path) -> bool:
    parts = set(p.parts)
    if parts & {"__pycache__", ".pytest_cache", ".venv", "release-artifacts", "backups", "build", "dist"}:
        return True
    if any(part.endswith(".egg-info") for part in parts):
        return True
    if p.suffix in {".pyc", ".pyo", ".db", ".sqlite", ".pem", ".key"}:
        return True
    if p.name in {".env", "credentials.json", "secrets.json"} or p.name.startswith(".env.") and p.name != ".env.example":
        return True
    return False

with tarfile.open(sdist_path, "w:gz") as tf:
    for rel in include_roots:
        target = root / rel
        if not target.exists():
            continue
        if target.is_file():
            tf.add(target, arcname=f"antxs-{version}/{rel}")
        else:
            for item in sorted(target.rglob("*")):
                if item.is_file() and not skip(item.relative_to(root)):
                    tf.add(item, arcname=f"antxs-{version}/{item.relative_to(root)}")
print(f"Created sdist: {sdist_path}")
PY

echo "[2/5] Membangun paket Debian (.deb) lokal jika dpkg-deb tersedia..."
if command -v dpkg-deb >/dev/null 2>&1; then
    DEB_STAGE="$(mktemp -d)"
    trap 'rm -rf "$DEB_STAGE"' EXIT
    mkdir -p "$DEB_STAGE/DEBIAN" \
             "$DEB_STAGE/usr/lib/python3/dist-packages" \
             "$DEB_STAGE/usr/bin" \
             "$DEB_STAGE/usr/share/doc/antxs"
    chmod 0755 "$DEB_STAGE" "$DEB_STAGE/usr" "$DEB_STAGE/usr/lib" "$DEB_STAGE/usr/lib/python3" \
               "$DEB_STAGE/usr/lib/python3/dist-packages" "$DEB_STAGE/usr/bin" \
               "$DEB_STAGE/usr/share" "$DEB_STAGE/usr/share/doc" "$DEB_STAGE/usr/share/doc/antxs"
    cp -r "$PROJECT_ROOT/src/antxs" "$DEB_STAGE/usr/lib/python3/dist-packages/"
    find "$DEB_STAGE/usr/lib/python3/dist-packages/antxs" -name "__pycache__" -type d -exec rm -rf {} +
    cat > "$DEB_STAGE/usr/bin/antxs" <<'EOF'
#!/usr/bin/python3
import sys
from antxs.cli.app import main
if __name__ == "__main__":
    raise SystemExit(main())
EOF
    chmod 0755 "$DEB_STAGE/usr/bin/antxs"
    cp "$PROJECT_ROOT/README.md" "$PROJECT_ROOT/LICENSE" "$PROJECT_ROOT/SECURITY.md" "$PROJECT_ROOT/PRIVACY.md" "$DEB_STAGE/usr/share/doc/antxs/"
    sed "s/__VERSION__/$VERSION/g" "$PROJECT_ROOT/packaging/debian/control.template" > "$DEB_STAGE/DEBIAN/control"
    chmod 0755 "$DEB_STAGE/DEBIAN"
    chmod 0644 "$DEB_STAGE/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$DEB_STAGE" "$OUT_DIR/antxs_${VERSION}_all.deb"
    rm -rf "$DEB_STAGE"
    trap - EXIT
else
    echo "dpkg-deb tidak ditemukan; pembuatan .deb dilewati."
fi

echo "[3/5] Membuat SBOM lokal (CycloneDX JSON)..."
python3 - <<PY
import hashlib, importlib.metadata as md, json, pathlib, datetime
out = pathlib.Path("$OUT_DIR")
version = "$VERSION"
deps = [
    # Direct core runtime + transitive core runtime
    ("typer", "direct_core", "required"),
    ("click", "transitive_core", "required"),
    ("shellingham", "transitive_core", "required"),
    ("annotated-doc", "transitive_core", "required"),
    ("rich", "direct_core", "required"),
    ("markdown-it-py", "transitive_core", "required"),
    ("pygments", "transitive_core", "required"),
    ("pydantic", "direct_core", "required"),
    ("pydantic-core", "transitive_core", "required"),
    ("annotated-types", "transitive_core", "required"),
    ("typing-extensions", "transitive_core", "required"),
    ("typing-inspection", "transitive_core", "required"),
    ("PyYAML", "direct_core", "required"),
    ("httpx", "direct_core", "required"),
    ("httpcore", "transitive_core", "required"),
    ("anyio", "transitive_core", "required"),
    ("h11", "transitive_core", "required"),
    ("idna", "transitive_core", "required"),
    ("certifi", "transitive_core", "required"),
    ("sniffio", "transitive_core", "required"),
    ("cryptography", "direct_core", "required"),
    ("cffi", "transitive_core", "required"),
    ("pycparser", "transitive_core", "required"),
    ("defusedxml", "direct_core", "required"),
    # Optional runtime extras (dashboard, pdf)
    ("fastapi", "direct_optional", "optional"),
    ("uvicorn", "direct_optional", "optional"),
    ("starlette", "transitive_optional", "optional"),
    ("jinja2", "direct_optional", "optional"),
    ("markupsafe", "transitive_optional", "optional"),
    ("reportlab", "direct_optional", "optional"),
    ("pillow", "transitive_optional", "optional"),
    ("charset-normalizer", "transitive_optional", "optional"),
]
components = []
for name, role, scope in deps:
    try:
        v = md.version(name)
        components.append({
            "type": "library",
            "name": name,
            "version": v,
            "scope": scope,
            "purl": f"pkg:pypi/{name.lower()}@{v}",
            "properties": [{"name": "antxs:dependency_role", "value": role}],
        })
    except md.PackageNotFoundError:
        continue
sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "component": {"type": "application", "name": "antxs", "version": version},
    },
    "components": components,
}
sbom_path = out / f"antxs-{version}-sbom.cdx.json"
sbom_path.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
print(f"Created SBOM: {sbom_path}")
PY

echo "[4/5] Menulis RELEASE_NOTES.md lokal..."
cat > "$OUT_DIR/RELEASE_NOTES.md" <<EOF
# ANTXS v${VERSION} — Release Notes (Local Build)

- **Tanggal Build:** $(date -u +"%Y-%m-%d %H:%M UTC")
- **Target OS:** Kali Linux Rolling (Python >= 3.11)
- **Artefak:** Python wheel, source tarball, Debian package (\`.deb\`), SBOM CycloneDX JSON, dan SHA256SUMS.
- **Catatan Privasi:** Dibangun sepenuhnya secara lokal. Belum dipublikasikan atau diunggah ke repositori remote mana pun.
- **Verifikasi Integritas:** Jalankan \`sha256sum -c SHA256SUMS\` di dalam direktori \`release-artifacts/v${VERSION}/\`.
EOF

echo "[5/5] Menghitung SHA256SUMS..."
chmod 0644 "$OUT_DIR"/*
(cd "$OUT_DIR" && sha256sum antxs* RELEASE_NOTES.md > SHA256SUMS)
chmod 0644 "$OUT_DIR/SHA256SUMS"

echo ""
echo "Build rilis lokal selesai di: $OUT_DIR"
ls -lh "$OUT_DIR"
