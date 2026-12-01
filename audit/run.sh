#!/bin/sh
# 本地一键复跑归因核对（离线；依赖全部在工作区内）。
# 可用 RUBY=/path/to/ruby bash audit/run.sh 指定 Ruby（需 >= 3.2，本机用 Homebrew Ruby 4.0）。
set -eu
cd "$(dirname "$0")/.."

# 工作区路径含中文，最小化环境（如 env -i）可能没有 LANG，导致 RubyGems
# 处理 gem 路径时出现 ASCII-8BIT/UTF-8 编码冲突；这里兜底一个 UTF-8 locale。
if [ -z "${LANG:-}" ] && [ -z "${LC_ALL:-}" ]; then
  for loc in C.UTF-8 en_US.UTF-8 zh_CN.UTF-8; do
    if locale -a 2>/dev/null | grep -Fqx "$loc"; then
      export LANG="$loc"
      break
    fi
  done
  export LANG="${LANG:-en_US.UTF-8}"
fi

if [ -z "${RUBY:-}" ]; then
  if [ -x /opt/homebrew/opt/ruby/bin/ruby ]; then
    RUBY=/opt/homebrew/opt/ruby/bin/ruby
  elif command -v ruby >/dev/null 2>&1; then
    RUBY=ruby
  else
    echo "未找到 Ruby（需要 >= 3.2，且能加载 audit/gemhome 与 .feedback/vendor 中的 gem）" >&2
    exit 127
  fi
fi

exec "$RUBY" audit/run_attribution_audit.rb "$@"
