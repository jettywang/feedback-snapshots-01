#!/usr/bin/env bash
# 校验模式发布流程 · 一键演练入口（值班人可直接执行）
# 用法：./drills/mode-release/run-drill.sh [透传给 drill.py all 的参数]
set -euo pipefail

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$KIT_DIR/../.." && pwd)"

# 优先使用仓库自带 venv（其中已可编辑安装 check-jsonschema）
if [[ -x "$REPO_ROOT/.venv/bin/python" ]]; then
  PY="$REPO_ROOT/.venv/bin/python"
  export CHECK_JSONSCHEMA_BIN="$REPO_ROOT/.venv/bin/check-jsonschema"
else
  PY="$(command -v python3)"
  if ! command -v check-jsonschema >/dev/null 2>&1; then
    echo "缺少 check-jsonschema：请先安装（pip install check-jsonschema）或使用仓库 .venv" >&2
    exit 3
  fi
fi
export PYTHONIOENCODING="utf-8"
export LANG="${LANG:-en_US.UTF-8}"

echo "==> 仓库根：$REPO_ROOT"
echo "==> Python：$PY"
"$PY" "$KIT_DIR/bin/drill.py" all "$@"
