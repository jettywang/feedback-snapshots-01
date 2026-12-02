#!/usr/bin/env bash
#
# RequestStore × Rails 中间件登记部署诊断 —— 可重跑入口。
#
# 依次演示三种启动方案，每个方案只发两个请求（一个正常、一个由宿主错误页
# 处理的失败），产出：
#   reports/<scenario>.json   机读证据（台账/栈/运行时顺序/错误页读取/核对）
#   reports/<scenario>.log    逐方案人类可读证据
#   reports/DIAGNOSTIC_REPORT.md  汇总切换依据报告
#
# 全程离线：依赖 gem 已随仓库放在 diagnostic/vendor/cache，由
# diagnostic/bundle-env 安装到 diagnostic/vendor/bundle。
set -u

DIAG_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$DIAG_DIR"

export RAILS_ENV="${RAILS_ENV:-production}"
export DIAG_SCENARIOS="${DIAG_SCENARIOS:-auto host_adjust reload_duplicate}"

mkdir -p reports

if [ ! -d vendor/bundle ] || ! ./bundle-env check >/dev/null 2>&1; then
  echo "[run.sh] Installing offline gems from vendor/cache ..."
  ./bundle-env install --local
fi

overall=0
for scenario in $DIAG_SCENARIOS; do
  echo "[run.sh] ==== scenario: $scenario ===="
  ./bundle-env exec ruby lib/diag/run_scenario.rb --scenario="$scenario" \
      > "reports/${scenario}.log" 2>&1
  code=$?
  echo "$code" > "reports/${scenario}.exit"
  if [ "$code" -ne 0 ]; then
    echo "[run.sh] scenario $scenario exited $code (see reports/${scenario}.log)"
    overall=1
  else
    echo "[run.sh] scenario $scenario evidence: reports/${scenario}.json"
  fi
done

./bundle-env exec ruby lib/diag/render_report.rb
render_code=$?
if [ "$render_code" -ne 0 ]; then
  overall=1
fi

echo "[run.sh] Report: $DIAG_DIR/reports/DIAGNOSTIC_REPORT.md"
if [ "$overall" -eq 0 ]; then
  echo "[run.sh] All scenarios completed with all checks passing."
else
  echo "[run.sh] Some scenarios/checks failed; inspect reports/."
fi
exit "$overall"
