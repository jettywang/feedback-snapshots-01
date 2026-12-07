#!/usr/bin/env bash
# 一键复跑迁移核对：优先使用仓库自带 .venv（含可编辑 XlsxWriter 与 pytest）。
set -euo pipefail
KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$KIT_DIR/.." && pwd)"
PY="$ROOT/.venv/bin/python"
if [[ ! -x "$PY" ]]; then
  PY="$(command -v python3)"
fi
exec "$PY" "$KIT_DIR/run_audit.py" "$@"
