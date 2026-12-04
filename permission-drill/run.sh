#!/usr/bin/env bash
# 权限演练可重跑入口。
# 优先使用任务自带的 .feedback vendored bundle（dry-core 1.2.0 + zeitwerk 2.8.3），
# 本地 dry-configurable 源码通过 -Ilib 加载（即本仓库工作区，而非已安装 gem）。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [[ -x "${REPO_ROOT}/.feedback/bundle-env" && -d "${REPO_ROOT}/.feedback/vendor" ]]; then
  exec env BUNDLE_FROZEN=true "${REPO_ROOT}/.feedback/bundle-env" \
    exec ruby -Ilib "${SCRIPT_DIR}/permission_drill.rb" "$@"
else
  exec ruby -I"${REPO_ROOT}/lib" "${SCRIPT_DIR}/permission_drill.rb" "$@"
fi
