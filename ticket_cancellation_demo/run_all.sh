#!/bin/sh
# 一键复现：mock 记录 SQL/钩子 -> SQLite 回放核对回滚与保全
set -eu
cd "$(dirname "$0")"
ROOT="$(cd .. && pwd)"

echo "########## 1/2  Sequel mock：记录实际 SQL 与钩子顺序 ##########"
ruby -I"$ROOT/lib" run_demo.rb

echo
echo "########## 2/2  本机 SQLite 客户端回放，核对回滚与保全 ##########"
ruby replay_verify.rb

echo
echo "产物："
echo "  artifacts/demo_report.json      三态回执（attempted/rolled_back/effective）"
echo "  artifacts/sql/*.sql             每个场景的真实业务 SQL 流"
echo "  artifacts/sql/audit_receipts.sql 保全回执 SQL"
echo "  artifacts/replay/               SQLite 回放库与断言结果"
