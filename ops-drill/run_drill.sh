#!/usr/bin/env bash
# 一键运行“后台写部分失败”本地演练（两个受控场景 + 同一值班恢复流程 + 证据报告）。
# 用法: ./ops-drill/run_drill.sh [传给 run-all 的参数，例如 --root /tmp/x]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -n "${PYTHON:-}" ]]; then
  PY_BIN="$PYTHON"
elif [[ -x "$SCRIPT_DIR/../.venv/bin/python" ]]; then
  PY_BIN="$SCRIPT_DIR/../.venv/bin/python"
else
  PY_BIN="$(command -v python3)"
fi

echo "[run_drill] python: $PY_BIN"
exec "$PY_BIN" "$SCRIPT_DIR/background_write_drill.py" run-all "$@"
