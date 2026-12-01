#!/usr/bin/env bash
# Optional cross-check: install the same fixture wheel with real pip into a
# SEPARATE temp target (Python 3.11 + pip from miniconda when available).
# This is not part of the primary installer-library pipeline; it records how
# mainstream pip treats the bytecode stage and its post-install RECORD
# (pip appends successfully generated .pyc rows to the rewritten RECORD).
#
# Args: <wheel> <demo_root> <evidence_dir>
set -euo pipefail

WHEEL="$1"
DEMO_ROOT="$2"
EVIDENCE="$3"

PY311="${WF_PY311:-/Users/apple/miniconda3/bin/python3.11}"
if [[ ! -x "$PY311" ]]; then
  PY311="$(command -v python3.11 || true)"
fi
if [[ -z "$PY311" ]]; then
  echo "[05] python3.11 not found; skipping pip cross-check"
  exit 0
fi

PIP_SITE="$DEMO_ROOT/pip-site-py311"
mkdir -p "$PIP_SITE" "$EVIDENCE/bytecode/pip311-pyc" "$EVIDENCE/stages"

echo "[05] using $PY311 ($("$PY311" --version 2>&1))"
set +e
"$PY311" -m pip install \
  --no-index --no-cache-dir --disable-pip-version-check \
  --target "$PIP_SITE" "$WHEEL" \
  > "$EVIDENCE/stages/05-pip-crosscheck.log" 2>&1
PIP_RC=$?
set -e
echo "[05] pip exit code: $PIP_RC (log: evidence/stages/05-pip-crosscheck.log)"

find "$PIP_SITE" -type f | sed "s#^$PIP_SITE/##" | sort \
  > "$EVIDENCE/stages/05-pip-files.txt"

PIP_RECORD="$(find "$PIP_SITE" -maxdepth 2 -name RECORD -path '*.dist-info/*' | head -1)"
if [[ -n "$PIP_RECORD" ]]; then
  cp "$PIP_RECORD" "$EVIDENCE/records/pip311-installed-RECORD.csv"
  grep -E '__pycache__|\.pyc' "$PIP_RECORD" > "$EVIDENCE/records/pip311-RECORD-pyc-rows.txt" || true
fi

{
  echo "# pip 3.11 cross-check pycache listing"
  find "$PIP_SITE/fdpkg" -name '*.pyc' -print 2>/dev/null | sort
  echo
  echo "# broken module pyc present?"
  if find "$PIP_SITE/fdpkg" -name 'broken*.pyc' | grep -q .; then
    find "$PIP_SITE/fdpkg" -name 'broken*.pyc'
  else
    echo "NO broken*.pyc (controlled failure reproduced under pip)"
  fi
} > "$EVIDENCE/bytecode/pip311-pyc-listing.txt"

# Preserve the pip-generated 3.11 bytecode objects as additional evidence.
find "$PIP_SITE/fdpkg" -name '*.pyc' -exec cp {} "$EVIDENCE/bytecode/pip311-pyc/" \; 2>/dev/null || true

echo "[05] cross-check evidence written"
exit 0
