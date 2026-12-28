#!/usr/bin/env bash
set -euo pipefail

# Export a clean, secret-free ZIP archive of encrypt-platform/ for local Ubuntu development.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_FILE="${1:-$(dirname "$REPO_ROOT")/encrypt-platform-source.zip}"

if command -v zip >/dev/null 2>&1; then
  (
    cd "$(dirname "$REPO_ROOT")"
    zip -r "$OUT_FILE" "$(basename "$REPO_ROOT")" \
      -x "*/node_modules/*" \
      -x "*/vendor/*" \
      -x "*/dist/*" \
      -x "*/bin/*" \
      -x "*/.env" \
      -x "*.sqlite" \
      -x "*.sqlite-wal" \
      -x "*.sqlite-shm" \
      -x "*.key" \
      -x "*.pem" \
      -x "*.secure"
  )
else
  python3 - "$REPO_ROOT" "$OUT_FILE" <<'PY'
import os, sys, zipfile
root, out = sys.argv[1], sys.argv[2]
base = os.path.dirname(root)
skip_dirs = {"node_modules", "vendor", "dist", "bin", ".git"}
skip_exts = {".sqlite", ".sqlite-wal", ".sqlite-shm", ".key", ".pem", ".secure", ".zip"}
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for f in filenames:
            if f == ".env" or any(f.endswith(ext) for ext in skip_exts):
                continue
            full = os.path.join(dirpath, f)
            zf.write(full, os.path.relpath(full, base))
PY
fi

echo "Exported clean repository to: $OUT_FILE"
