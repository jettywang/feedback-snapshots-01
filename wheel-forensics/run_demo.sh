#!/usr/bin/env bash
# End-to-end reproducible demonstration of the wheel-install forensics flow.
#
#   1. build the minimal fixture wheel (with one planted SyntaxError module)
#   2. install it into a FRESH directory under $TMPDIR using the checkout of
#      the `installer` library (copy + post-install RECORD stage only)
#   3. run the explicit local bytecode stage: one controlled failure recorded
#   4. run the forensic audit: separate RECORDs, classification, offline bytes
#   5. emit reverse-lookup chains from designated files
#   6. optional real-pip (Python 3.11) cross-check
#
# All durable evidence lands in wheel-forensics/evidence/; the live install
# tree stays in a temp directory under $TMPDIR and its path is recorded in
# evidence/run-meta.json and wheel-forensics/demo-root.env.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FORENSICS_DIR="$SCRIPT_DIR"
REPO_ROOT="$(cd "$FORENSICS_DIR/.." && pwd)"

PY="${WF_PYTHON:-$REPO_ROOT/.venv/bin/python}"
if [[ ! -x "$PY" ]]; then
  PY="$(command -v python3)"
fi
echo "[run] interpreter: $PY ($("$PY" --version 2>&1))"

EVIDENCE="$FORENSICS_DIR/evidence"
rm -rf "$EVIDENCE"
mkdir -p "$EVIDENCE"/{records,stages,manifest,audit,bytecode/dis,bytecode/recheck,reverse-lookup,wheel}

TMP_BASE="${TMPDIR:-/tmp}"
DEMO_ROOT="$(mktemp -d "$TMP_BASE/wf-demo-XXXXXX")"
WHEEL_DIR="$DEMO_ROOT/wheel"
INSTALL_ROOT="$DEMO_ROOT/site"
mkdir -p "$WHEEL_DIR" "$INSTALL_ROOT"
WHEEL="$WHEEL_DIR/forensicdemo-1.0.0-py3-none-any.whl"

echo "[run] DEMO_ROOT=$DEMO_ROOT"
echo "[run] INSTALL_ROOT=$INSTALL_ROOT"

# ---- Stage 0: build fixture wheel ---------------------------------------
"$PY" "$FORENSICS_DIR/scripts/01_build_fixture_wheel.py" \
  --workdir "$DEMO_ROOT/build" \
  --wheel-out "$WHEEL" 2>&1 | tee "$EVIDENCE/stages/01-build.log"
cp "$WHEEL" "$EVIDENCE/wheel/"
WHEEL_SHA="$(shasum -a 256 "$WHEEL" | awk '{print $1}')"

# ---- Stage 1: install via the installer library (copy + RECORD) ---------
"$PY" "$FORENSICS_DIR/scripts/02_install_with_installer.py" \
  --wheel "$WHEEL" \
  --root "$INSTALL_ROOT" \
  --stage-json "$EVIDENCE/stages/stage-copy.json" 2>&1 \
  | tee "$EVIDENCE/stages/02-install.log"

# ---- Stage 2: explicit bytecode generation with one controlled failure ---
set +e
"$PY" "$FORENSICS_DIR/scripts/03_bytecode_stage.py" \
  --root "$INSTALL_ROOT" \
  --out "$EVIDENCE/stages/stage-bytecode.json" \
  --bytecode-dir "$EVIDENCE/bytecode" \
  --recheck-dir "$EVIDENCE/bytecode/recheck" \
  --expect-failure fdpkg/broken.py 2>&1 \
  | tee "$EVIDENCE/stages/03-bytecode.log"
BC_RC=${PIPESTATUS[0]}
set -e
if [[ "$BC_RC" -ne 0 ]]; then
  echo "[run] bytecode stage reported controlled-failure mismatch (rc=$BC_RC)" >&2
  exit "$BC_RC"
fi

# ---- Stage 3: forensic audit ---------------------------------------------
"$PY" "$FORENSICS_DIR/scripts/04_forensic_audit.py" audit \
  --wheel "$WHEEL" \
  --root "$INSTALL_ROOT" \
  --evidence "$EVIDENCE" \
  --bytecode-stage "$EVIDENCE/stages/stage-bytecode.json" 2>&1 \
  | tee "$EVIDENCE/stages/04-audit.log"

# ---- Stage 4: reverse-lookup chains from designated files ----------------
PYC_ALPHA="$(ls "$INSTALL_ROOT"/fdpkg/__pycache__/alpha.cpython-*.pyc | head -1)"
PYC_INIT="$(ls "$INSTALL_ROOT"/fdpkg/__pycache__/__init__.cpython-*.pyc | head -1)"

run_locate() {
  local name="$1" target="$2"
  "$PY" "$FORENSICS_DIR/scripts/04_forensic_audit.py" locate \
    --wheel "$WHEEL" --root "$INSTALL_ROOT" \
    --bytecode-stage "$EVIDENCE/stages/stage-bytecode.json" \
    --target "$target" \
    --out "$EVIDENCE/reverse-lookup/${name}.txt" 2>&1 \
    | tee "$EVIDENCE/reverse-lookup/${name}.console.txt"
}
run_locate locate-alpha-source "$INSTALL_ROOT/fdpkg/alpha.py"
run_locate locate-alpha-pyc "$PYC_ALPHA"
run_locate locate-init-pyc "$PYC_INIT"
run_locate locate-broken-source "$INSTALL_ROOT/fdpkg/broken.py"
run_locate locate-seed-data "$INSTALL_ROOT/fdpkg/data/seed.txt"
"$PY" "$FORENSICS_DIR/scripts/04_forensic_audit.py" trace \
  --wheel "$WHEEL" --root "$INSTALL_ROOT" \
  --bytecode-stage "$EVIDENCE/stages/stage-bytecode.json" \
  --member fdpkg/broken.py \
  --out "$EVIDENCE/reverse-lookup/trace-broken-member.txt" 2>&1 \
  | tee "$EVIDENCE/reverse-lookup/trace-broken-member.console.txt"

# ---- Stage 5: optional real-pip cross-check (non-fatal) ------------------
if bash "$FORENSICS_DIR/scripts/05_pip_crosscheck.sh" "$WHEEL" "$DEMO_ROOT" "$EVIDENCE" \
     2>&1 | tee "$EVIDENCE/stages/05-pip-crosscheck-run.log"; then
  echo "[run] pip cross-check completed"
else
  echo "[run] pip cross-check unavailable or failed; main evidence unaffected"
fi

# ---- Run metadata + persistent pointer to the temp install --------------
cat > "$EVIDENCE/run-meta.json" <<JSON
{
  "run_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "interpreter": "$PY",
  "python_version": "$("$PY" --version 2>&1)",
  "tmp_base": "$TMP_BASE",
  "demo_root": "$DEMO_ROOT",
  "install_root": "$INSTALL_ROOT",
  "wheel_path": "$WHEEL",
  "wheel_sha256": "$WHEEL_SHA",
  "evidence_dir": "$EVIDENCE",
  "notes": "The live install tree is under TMPDIR and may be cleaned by the OS; all durable evidence (records, ledgers, manifests, bytecode copies, disassembly, reports) is copied under wheel-forensics/evidence/."
}
JSON
cat > "$FORENSICS_DIR/demo-root.env" <<ENV
WF_DEMO_ROOT="$DEMO_ROOT"
WF_INSTALL_ROOT="$INSTALL_ROOT"
WF_WHEEL="$WHEEL"
ENV

echo
echo "[run] DONE. Evidence tree:"
find "$EVIDENCE" -type f | sed "s#$EVIDENCE/##" | sort
echo
echo "[run] Live install root (temporary): $INSTALL_ROOT"
echo "[run] Report: $FORENSICS_DIR/README.md"
