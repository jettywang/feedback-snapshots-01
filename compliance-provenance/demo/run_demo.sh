#!/usr/bin/env bash
# Reproducible end-to-end review demo.
# Builds the tiny wheel, installs it through wheel_provenance (built on the
# public pypa/installer API) with the caller's local approval metadata, runs the
# independent on-disk verifier, exercises ordinary importlib.metadata checks and
# the generated console script, and inventories the resulting files.
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "$DEMO_DIR/.." && pwd)"
REPO_ROOT="$(cd "$PKG_DIR/.." && pwd)"
OUT="$PKG_DIR/out"

PYTHON_BIN="${PYTHON:-$REPO_ROOT/.venv/bin/python}"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="$(command -v python3)"
fi

export PYTHONPATH="$PKG_DIR${PYTHONPATH:+:$PYTHONPATH}"
# Keep the reviewed tree exactly equal to the RECORD-tracked files: no .pyc
# caches are written by the smoke imports / console-script execution.
export PYTHONDONTWRITEBYTECODE=1

rm -rf "$OUT"
mkdir -p "$OUT/logs"

WHEEL="$OUT/dist/compliance_demo-1.0.0-py3-none-any.whl"
CALLER="$DEMO_DIR/deployment-approval.json"
TARGET="$OUT/installed"
PURELIB="$TARGET/lib/python3.12/site-packages"

if command -v shasum >/dev/null 2>&1; then
  wheel_sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
elif command -v sha256sum >/dev/null 2>&1; then
  wheel_sha256() { sha256sum "$1" | awk '{print $1}'; }
else
  wheel_sha256() { "$PYTHON_BIN" -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }
fi

echo "== 1/6 build small wheel (stdlib-only, deterministic) =="
"$PYTHON_BIN" "$DEMO_DIR/build_demo_wheel.py" --out "$OUT/dist" | tee "$OUT/logs/build.log"
echo "wheel file sha256: $(wheel_sha256 "$WHEEL")"

echo
echo "== 2/6 backend install: wheel + one caller local metadata item =="
"$PYTHON_BIN" -m wheel_provenance.cli install \
  --wheel "$WHEEL" \
  --target "$TARGET" \
  --caller-metadata "$CALLER" 2>&1 | tee "$OUT/logs/install.log"

echo
echo "== 3/6 independent reviewer verification (write source + approval) =="
"$PYTHON_BIN" -m wheel_provenance.cli verify \
  --target "$TARGET" \
  --wheel "$WHEEL" \
  --caller-metadata "$CALLER" 2>&1 | tee "$OUT/logs/verify.log"

echo
echo "== 4/6 ordinary install checks: importlib.metadata + package smoke =="
PYTHONPATH="$PURELIB" "$PYTHON_BIN" - <<'PY'
import importlib.metadata as im

dist = im.distribution("compliance-demo")
print("importlib.metadata Name/Version:", dist.metadata["Name"], dist.metadata["Version"])
print("INSTALLER file:", repr(dist.read_text("INSTALLER").strip()))
manifest = dist.read_text("provenance/deployment-provenance.json")
print("provenance manifest readable via importlib.metadata:", len(manifest), "bytes")

import compliance_demo
print("package smoke:", compliance_demo.hello("reviewer"))
PY

echo
echo "== 5/6 generated console script (installer-generated category) =="
PYTHONPATH="$PURELIB" "$TARGET/bin/compliance-demo"

echo
echo "== 6/6 on-disk inventory =="
( cd "$TARGET" && find . -type f | sort ) | tee "$OUT/logs/files.txt"

echo
echo "Demo artifacts under: $OUT"
echo "Reviewer checklist:   $PKG_DIR/REVIEW-CHECKLIST.md"
