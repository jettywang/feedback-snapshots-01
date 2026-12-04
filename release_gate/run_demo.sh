#!/usr/bin/env bash
# Re-runnable release-gate duty demo for FB-20261205-WORK-58481.
#
# Runs the exact operational sequence from the task prompt as separate CLI
# processes (each step writes/reads JSON evidence under out/demo/state):
#   1. seed state from case_data (company vocab v1 lacks the local id)
#   2. round 1: the SAME declaration against BOTH project gates
#   3. register the ordinary local identifier in the company vocabulary (v1 -> v2)
#   4. recheck the persisted prior conclusions and the old approval at current version
#   5. open exactly ONE exception approval (internal project, exact WITH combo)
#   6. round 2: run the same declaration against both gates again
#   7. duty dashboard + independent verification + pytest suite
#
# Usage:  ./release_gate/run_demo.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CASE_DIR="${SCRIPT_DIR}/case_data"
OUT_DIR="${SCRIPT_DIR}/out/demo"
STATE_DIR="${OUT_DIR}/state"
LOG="${SCRIPT_DIR}/out/demo-run.log"

mkdir -p "${OUT_DIR}" "${SCRIPT_DIR}/out"
cd "${REPO_ROOT}"

PYTHON_BIN="${PYTHON:-}"
if [[ -z "${PYTHON_BIN}" ]]; then
  if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
    PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
  else
    PYTHON_BIN="python3"
  fi
fi
export PYTHONPATH="${REPO_ROOT}/src:${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}"

# Mirror a run to the canonical log with (from the repo root):
#   ./release_gate/run_demo.sh 2>&1 | tee release_gate/out/demo-run.log
# The script itself writes everything to stdout/stderr so it works in plain CI.

DECL="ACME-LOCAL-EULA-1.0 WITH Classpath-exception-2.0"
LOCAL_KEY="ACME-LOCAL-EULA-1.0"

echo "############################################################################################"
echo "# 发布门禁值班演练 FB-20261205-WORK-58481"
echo "# repo: ${REPO_ROOT}"
echo "# python: ${PYTHON_BIN}"
"${PYTHON_BIN}" -c "import license_expression; print('# license-expression:', license_expression.__file__)"
echo "# log: ${LOG}"
echo "############################################################################################"

echo; echo "==> [0/8] 播种运行时状态（词表 v1 不含本地标识；审批台账含旧批准 APR-2025-1107-OLD）"
"${PYTHON_BIN}" -m release_gate.cli init-state \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}" --force

echo; echo "==> [1/8] 初始词表查询：普通本地标识应为 UNKNOWN（先是未知）"
"${PYTHON_BIN}" -m release_gate.cli vocab-show \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}" \
  --vocab company-registry --key "${LOCAL_KEY}"

echo; echo "==> [2/8] 第一轮门禁：同一声明按两个项目的实际门禁各执行一遍（例外批准未打开）"
"${PYTHON_BIN}" -m release_gate.cli gate-run \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}" \
  --project internal-acme --expression "${DECL}" --round r1
"${PYTHON_BIN}" -m release_gate.cli gate-run \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}" \
  --project partner-co --expression "${DECL}" --round r1

echo; echo "==> [3/8] 补词表：把本地标识登记进公司登记词表（1.0.0 -> 1.1.0，指纹变化）"
"${PYTHON_BIN}" -m release_gate.cli vocab-register \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}" \
  --key "${LOCAL_KEY}" --role license \
  --alias "ACME Local EULA 1.0" \
  --note "值班补登：内部项目自有普通本地标识"
"${PYTHON_BIN}" -m release_gate.cli vocab-show \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}" \
  --vocab company-registry --key "${LOCAL_KEY}"

echo; echo "==> [4/8] 切换词表后用当前版本复核上一份结论 + 旧批准能否继续"
"${PYTHON_BIN}" -m release_gate.cli recheck \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}"

echo; echo "==> [5/8] 打开一项例外批准（仅 internal-acme 项目、仅该 WITH 规范组合）"
"${PYTHON_BIN}" -m release_gate.cli approval-grant \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}" \
  --project internal-acme --expression "${DECL}" \
  --approval-id APR-2026-1205-WITH --by release-duty-oncall

echo; echo "==> [6/8] 第二轮门禁：批准打开后，同一声明再按两个项目门禁各跑一遍"
"${PYTHON_BIN}" -m release_gate.cli gate-run \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}" \
  --project internal-acme --expression "${DECL}" --round r2
"${PYTHON_BIN}" -m release_gate.cli gate-run \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}" \
  --project partner-co --expression "${DECL}" --round r2

echo; echo "==> [7/8] 值班看板（区分仍缺词条 / 解析通过但组合不获准 / 旧批准可继续）"
"${PYTHON_BIN}" -m release_gate.cli dashboard \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}"

echo; echo "==> [7b/8] 从已写入的决策/复核/台账汇总 consolidated 报告"
"${PYTHON_BIN}" -m release_gate.cli report \
  --case "${CASE_DIR}" --state "${STATE_DIR}" --out "${OUT_DIR}"

echo; echo "==> [8/8] 独立校验（硬编码预期 + 库契约探针 + 写入重读）"
"${PYTHON_BIN}" -m release_gate.cli verify \
  --case "${CASE_DIR}" --out "${OUT_DIR}"

echo; echo "==> 原型 pytest 套件"
if "${PYTHON_BIN}" -m pytest --version >/dev/null 2>&1; then
  cd "${REPO_ROOT}"
  "${PYTHON_BIN}" -m pytest -q -o addopts= tests/test_release_gate.py
else
  echo "WARN: ${PYTHON_BIN} 中没有 pytest，跳过原型测试（使用 .feedback 虚拟环境可运行）"
fi

echo; echo "############################################################################################"
echo "# DONE. 关键产物："
echo "#   ${LOG}"
echo "#   ${OUT_DIR}/demo-report.md"
echo "#   ${OUT_DIR}/demo-report.json"
echo "#   ${OUT_DIR}/dashboard.md"
echo "#   ${OUT_DIR}/verification.json"
echo "#   ${STATE_DIR}/decisions.json  (四次门禁结论)"
echo "#   ${STATE_DIR}/rechecks.json   (当前版本复核记录)"
echo "#   ${STATE_DIR}/ledger/approvals.json (旧批准 + 新例外批准)"
echo "############################################################################################"
