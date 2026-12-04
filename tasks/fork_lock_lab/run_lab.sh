#!/usr/bin/env bash
# 一键运行 filelock 子进程继承试验的全部场景。
# 用法: bash tasks/fork_lock_lab/run_lab.sh [传给 lock_lab.py run 的参数...]
# 例:   bash tasks/fork_lock_lab/run_lab.sh --hold 0.8 --tail 0.4   # 快速冒烟
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$LAB_DIR/../.." && pwd)"
PYTHON_BIN="${PYTHON:-$REPO_ROOT/.venv/bin/python}"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="$(command -v python3)"
fi
OUT_ROOT="${FORK_LAB_OUT_ROOT:-$LAB_DIR/artifacts}"
mkdir -p "$OUT_ROOT"
STAMP="$(date +%Y%m%d-%H%M%S)"
LOG="$OUT_ROOT/lab-run-$STAMP.log"

echo "[run_lab] python : $PYTHON_BIN"
echo "[run_lab] out    : $OUT_ROOT"
echo "[run_lab] log    : $LOG"
"$PYTHON_BIN" -c "import filelock; print('[run_lab] filelock', filelock.__version__, filelock.__file__)"
"$PYTHON_BIN" "$LAB_DIR/lock_lab.py" run --scenario all --out-root "$OUT_ROOT" "$@" 2>&1 | tee "$LOG"
