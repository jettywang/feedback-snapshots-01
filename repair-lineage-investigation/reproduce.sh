#!/usr/bin/env bash
# Reproduce the cibuildwheel repair-stage lineage investigation from scratch.
# Fully local: synthetic wheels + an action-recording repair double. No network.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -z "${PYTHON_BIN:-}" ]]; then
  if [[ -x "$REPO_ROOT/.venv/bin/python" ]]; then
    PYTHON_BIN="$REPO_ROOT/.venv/bin/python"
  else
    PYTHON_BIN="$(command -v python3)"
  fi
fi

cd "$SCRIPT_DIR"
echo "==> Python: $PYTHON_BIN ($("$PYTHON_BIN" -c 'import sys; print(sys.version.split()[0])'))"

echo "==> [1/4] Check cibuildwheel real-stage anchors in the pinned source"
"$PYTHON_BIN" -m cibw_forensics.grounding

echo "==> [2/4] Replay case-rename + case-candidates into archive/"
rm -rf archive
"$PYTHON_BIN" -m cibw_forensics.orchestrate --archive "$SCRIPT_DIR/archive"

echo "==> [3/4] Rebuild lineage graph and write the Chinese duty report"
"$PYTHON_BIN" -m cibw_forensics.analyze --archive "$SCRIPT_DIR/archive"

echo "==> [4/4] Run all forensic checks"
"$PYTHON_BIN" -m cibw_forensics.verify --archive "$SCRIPT_DIR/archive"

echo "==> Package portable evidence tarball"
mkdir -p dist
TARBALL="dist/cibw-repair-lineage-archive.tar.gz"
rm -f "$TARBALL" "$TARBALL.sha256"
tar -czf "$TARBALL" -C "$SCRIPT_DIR" archive
shasum -a 256 "$TARBALL" > "$TARBALL.sha256"

echo
echo "==> Reproduction complete."
echo "    Duty report : $SCRIPT_DIR/archive/reports/duty-report.md"
echo "    Lineage JSON: $SCRIPT_DIR/archive/reports/lineage.json"
echo "    Evidence tar: $SCRIPT_DIR/$TARBALL"
cat "$TARBALL.sha256"
