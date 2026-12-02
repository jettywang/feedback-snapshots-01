#!/bin/bash
# One-command reproduction of the whole review pipeline.
# Produces the six preserved artifacts under artifacts/ and all evidence/.
# Nothing here executes the synthesized Mach-O binaries; clang only compiles
# and lipo/codesign/otool are used as static file tools.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

bash "$SCRIPT_DIR/01_build_samples.sh" | tee evidence/build.log
ruby "$SCRIPT_DIR/02_make_artifacts.rb" | tee evidence/ruby_driver_stdout.txt
python3 "$SCRIPT_DIR/03_verify_independent.py" | tee evidence/verify_stdout.txt
bash "$SCRIPT_DIR/04_byte_checks.sh"
bash "$SCRIPT_DIR/05_arch_codesign.sh"

find artifacts -type f -name '*.bin' | sort | while read -r f; do
  shasum -a 256 "$f"
done > evidence/MANIFEST_artifacts.sha256
echo "[run_all] manifest -> evidence/MANIFEST_artifacts.sha256"
