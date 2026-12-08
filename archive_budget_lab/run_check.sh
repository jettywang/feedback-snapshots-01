#!/usr/bin/env bash
# Reproducible end-to-end check for the MessagePack archive two-budget lab.
# Runs the deterministic corpus generator, the 34-cell entry comparison
# (unpackb vs Unpacker vs BudgetedArchiveReader, C + pure-Python backends)
# and the acceptance criteria.  Writes JSON + Markdown evidence under
# archive_budget_lab/evidence/.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"
if [ -x "$REPO_ROOT/.venv/bin/python" ]; then
  PY="$REPO_ROOT/.venv/bin/python"
else
  PY="$(command -v python3)"
fi
export PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"
echo "### python: $($PY --version 2>&1) @ $PY"
echo "### msgpack: $($PY -c 'import msgpack; print(msgpack.__version__, msgpack.__file__)' 2>&1)"
exec "$PY" -m archive_budget_lab.verify "$@"
