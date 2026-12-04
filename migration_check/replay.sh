#!/usr/bin/env bash
# 兼容标签迁移核对的本机重放入口：优先使用仓库 .venv（dep-logic 可编辑安装）。
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"
if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON="${REPO_ROOT}/.venv/bin/python"
else
  PYTHON="python3"
fi
exec "${PYTHON}" "${SCRIPT_DIR}/replay.py" "$@"
