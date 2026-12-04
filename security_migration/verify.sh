#!/usr/bin/env bash
# 安全配置迁移接入 · 一键验证（演示断言 + RSpec）
# 用法: sh security_migration/verify.sh
set -eo pipefail

PKG_DIR="$(cd "$(dirname "$0")" && pwd)"
WS_ROOT="$(cd "$PKG_DIR/.." && pwd)"
cd "$WS_ROOT"

echo "== [1/3] 纯标准库演示（三份配置 + 反例 + 回退） =="
ruby "$PKG_DIR/examples/run_demo.rb" | tail -n 6

echo
echo "== [2/3] 含 dry-configurable 桥接的完整演示 =="
.feedback/bundle-env exec ruby -Ilib -Isecurity_migration/lib "$PKG_DIR/examples/run_demo.rb" | tail -n 6

echo
echo "== [3/3] 接入层 RSpec =="
.feedback/bundle-env exec rspec --options /dev/null \
  -Isecurity_migration/lib -Ilib security_migration/spec

echo
echo "全部验证通过。"
