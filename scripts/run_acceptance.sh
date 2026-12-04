#!/usr/bin/env bash
# 三次临时目录部署验收：旧锁尚在 / 旧锁归还 / 设置权限报错（含同检查续跑）。
# 用法: scripts/run_acceptance.sh
# 可选环境变量: PYTHON（解释器）、ACCEPTANCE_OUT（验收根目录，默认 $TMPDIR/lockdir-switch-acceptance）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
if [[ ! -x "$PY" ]]; then
  PY="$(command -v python3)"
fi

export PYTHONPATH="$ROOT/src:$ROOT${PYTHONPATH:+:$PYTHONPATH}"
OUT_ROOT="${ACCEPTANCE_OUT:-${TMPDIR:-/tmp}/lockdir-switch-acceptance}"
mkdir -p "$OUT_ROOT"

echo ">> 使用解释器: $PY"
echo ">> 验收输出根目录: $OUT_ROOT"
"$PY" -m lockdir_switch.acceptance --output-root "$OUT_ROOT"

LATEST="$(ls -dt "$OUT_ROOT"/run-* 2>/dev/null | head -1 || true)"
if [[ -z "$LATEST" ]]; then
  echo "未找到验收运行目录" >&2
  exit 1
fi

DEST="$ROOT/lockdir_switch/acceptance-records/latest"
mkdir -p "$ROOT/lockdir_switch/acceptance-records"
rm -rf "$DEST"
cp -R "$LATEST" "$DEST"
cp "$LATEST/验收报告.md" "$ROOT/lockdir_switch/acceptance-records/acceptance-report.md"
cp "$LATEST/summary.json" "$ROOT/lockdir_switch/acceptance-records/summary.json"

echo
echo ">> 部署记录已复制到: $DEST"
echo ">> 验收报告: $ROOT/lockdir_switch/acceptance-records/acceptance-report.md"
