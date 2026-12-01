#!/usr/bin/env bash
# Make the frozen evidence read-only and record sha256 of every evidence file.
# Run AFTER the matrix and report generation are finished; verification can
# still read/hash the files afterwards.
set -eu
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PKG_ROOT"
chmod -R a-w materials case
find materials case -type f -print0 | sort -z | xargs -0 shasum -a 256 > EVIDENCE-SHA256.txt
chmod 444 EVIDENCE-SHA256.txt
echo "[freeze] evidence locked; checksums -> $PKG_ROOT/EVIDENCE-SHA256.txt"
