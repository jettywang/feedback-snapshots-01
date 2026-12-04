#!/usr/bin/env bash
# 一键复现：聚焦测试 + 端到端 demo + replay 校验。
# 从仓库根目录执行：sbom_ledger/run-demo.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${ROOT}/.venv/bin/python"
if [[ ! -x "${PY}" ]]; then
  PY="$(command -v python3)"
fi
cd "${ROOT}"

echo "== 1/3 聚焦测试 =="
"${PY}" -m pytest sbom_ledger/tests -q -o addopts=""

echo "== 2/3 端到端 demo（生成 out/ 全部产物）=="
"${PY}" -m sbom_ledger.cli demo

echo "== 3/3 replay 独立校验 =="
"${PY}" -m sbom_ledger.cli replay >/dev/null
echo "全部完成。查看 sbom_ledger/out/run-summary.md"
