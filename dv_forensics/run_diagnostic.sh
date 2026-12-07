#!/usr/bin/env bash
# 一键重验：重建合成工作簿 -> 解包逐格诊断 -> 字面门禁 -> 不变量自检。
# 只需要 python3（标准库）；生成器使用仓库内的 XlsxWriter 源码。
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE/.."

PY="${PYTHON:-python3}"

echo "== [1/4] 用 XlsxWriter 生成两张合成表 + 母版 =="
"$PY" "$HERE/build_lab.py"

echo "== [2/4] 解包 + 逐格引用模型 + 报告 =="
"$PY" "$HERE/diagnose.py" --check

echo "== [3/4] 单独运行“只按公式字面”的门禁 =="
"$PY" "$HERE/literal_gate.py" >/dev/null
echo "    字面裁决: $HERE/out/literal_verdict.json"

echo "== [4/4] 产物清单 =="
ls -1 "$HERE/out" | sed 's/^/    out\//'

echo
echo "完成。阅读 $HERE/out/DIAGNOSTIC_REPORT.md"
