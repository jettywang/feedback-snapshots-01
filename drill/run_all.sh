#!/bin/sh
# 一键顺序执行演练三步骤（从仓库根目录运行；脚本会自行切到仓库根）。
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

echo "### [1/3] 编排器：准备现场并执行保全场景与普通附件首试"
.feedback/bundle-env exec ruby drill/run_drill.rb

echo
echo "### [2/3] 值班员：读回目录/保全回执，按原存储键重试并定稿"
.feedback/bundle-env exec ruby drill/oncall_reconcile.rb

echo
echo "### [3/3] 独立验收探针"
.feedback/bundle-env exec ruby drill/verify_drill.rb
