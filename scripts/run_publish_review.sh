#!/usr/bin/env bash
# 一键复现样式发布复核场景：
#   1) 生成两个同名资料目录 + 主样式 + 本地清单（catalog-alpha 为已批准 2.1.0，
#      catalog-beta 仍为 declaration_only）；
#   2) 用 tinycss2 实际解析 @import、做清单绑定与内容哈希复核；
#   3) 产出 out/ 下的解析报告、绑定报告、Markdown 报告与回执台账；
#   4) 打印发布人查询视图并校验回执签名。
set -euo pipefail
cd "$(dirname "$0")/.."

PY=".venv/bin/python"
if [[ ! -x "$PY" ]]; then
  PY="$(command -v python3)"
fi

echo "== 1/4 生成场景（approved 终态） =="
"$PY" -m release_review.scenario --scene scenario --state approved

echo "== 2/4 解析 + 依赖绑定 + 复核回执 =="
"$PY" -m release_review run --scene scenario --out out --fresh

echo "== 3/4 发布人查询：全部回执 =="
"$PY" -m release_review query --out out

echo "== 4/4 回执台账完整性校验 =="
"$PY" -m release_review verify-ledger --out out

echo
echo "完成。报告：out/review-report.md；台账：out/ledger/receipts.jsonl"
echo "按记录查询示例：$PY -m release_review query --out out --record MAT-TOKENS-ALPHA"
