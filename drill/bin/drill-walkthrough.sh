#!/usr/bin/env bash
# Guided, fully local native->polling switchover drill.
# Every step is a separate CLI call so state.json/ledger.jsonl visibly carry
# the run across processes, exactly like a change worked over a shift handover.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/bin/driver-switch"
RUN_DIR="$ROOT/drill-run"

step() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$1"; }

rm -rf "$RUN_DIR"
step "0. 初始化演练台账（只追加 ledger.jsonl + 派生 state.json）"
"$BIN" init

step "1. 正常原生监听：两个目录各取一个原生批次（驱动身份/完整性可见）"
"$BIN" native-observe svc-a --tick 4
"$BIN" native-observe svc-b --tick 4

step "2. 主机安全设置切换为轮询（force_polling），原生驱动停止，盲区打开"
"$BIN" switch --tick 5

step "3. 首轮轮询重建（t=6，两目录均可读、扫描完整）"
"$BIN" sweep svc-b --tick 6
"$BIN" sweep svc-a --tick 6

step "4. 重建失败分支（t=8）：svc-a 故障保留缺口，svc-b 仍可继续被检查"
"$BIN" sweep svc-a --tick 8
"$BIN" sweep svc-b --tick 8

step "5. 缺口未补齐前尝试恢复依赖——必须被门禁阻断"
"$BIN" restore || echo ">> 已按预期阻断（exit 2），监控仍不可被依赖"

step "6. 清除 svc-a 故障（t=10）并执行补齐扫描（t=11/t=12）"
"$BIN" clear-fault svc-a --tick 10
"$BIN" backfill svc-a --tick 11
"$BIN" backfill svc-b --tick 11
"$BIN" backfill svc-a --tick 12
"$BIN" backfill svc-b --tick 12

step "7. 就绪门禁：四项全绿才允许恢复依赖"
"$BIN" readiness

step "8. 恢复依赖并核对台账哈希链"
"$BIN" restore
"$BIN" verify

step "9. 值班人状态轨迹（按时间顺序的完整证据链）"
"$BIN" trajectory
