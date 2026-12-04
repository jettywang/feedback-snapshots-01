#!/usr/bin/env bash
# 可复跑的部署锁定演练入口。
# 优先使用任务预置的 .feedback/bundle-env（固定依赖）；
# 否则回退到系统 Ruby（deployment_drill.rb 会自行把仓库 lib 与 vendor gems 加入 LOAD_PATH）。
set -euo pipefail

SOURCE="${BASH_SOURCE[0]:-$0}"
SCRIPT_DIR="$(cd "$(dirname "${SOURCE}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [ -x "${REPO_ROOT}/.feedback/bundle-env" ]; then
  exec "${REPO_ROOT}/.feedback/bundle-env" exec ruby "${SCRIPT_DIR}/deployment_drill.rb" "$@"
else
  exec ruby -I"${REPO_ROOT}/lib" "${SCRIPT_DIR}/deployment_drill.rb" "$@"
fi
