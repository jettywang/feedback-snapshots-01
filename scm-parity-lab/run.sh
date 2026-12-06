#!/usr/bin/env bash
# Reproduce the two-checkout setuptools-scm parity matrix.
#
# Requirements: a Python with setuptools-scm (and its setuptools/wheel
# integration). Defaults to the workspace .venv editable install.
# Override with: LAB_PYTHON=/path/to/python ./run.sh
#
# Run repositories and build trees are created under $TMPDIR/scm-parity-lab/runs
# (override with LAB_RUN_ROOT). Measurements land in ./results/.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="${LAB_PYTHON:-$HERE/../.venv/bin/python}"
exec "$PYTHON_BIN" "$HERE/lab.py" "$@"
