#!/bin/sh
# Reproducible local check for the PaperTrail read-only recovery plan.
# Uses the offline ActiveRecord/PaperTrail bundle under .feedback/vendor and
# the locally cached precompiled sqlite3 gem (no network required).
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
GEM_HOME_DIR="$ROOT/.feedback/vendor/ruby/4.0.0"
export GEM_HOME="$GEM_HOME_DIR"

if ! ruby -e 'require "sqlite3"' 2>/dev/null; then
  CACHED_GEM=""
  for candidate in \
    "/Users/apple/.bundle/cache/gems/rubygems.org.443.29b0360b937aa4d161703e6160654e47/sqlite3-2.10.2-arm64-darwin.gem" \
    "/Users/apple/Documents/用户反馈项目/batches/feedback-20261130-backend-security-280-7558/ruby-package-cache/sqlite3-2.10.2-arm64-darwin.gem" \
    "$HOME/.bundle/cache/gems/rubygems.org.443.29b0360b937aa4d161703e6160654e47/sqlite3-2.10.2-arm64-darwin.gem"; do
    if [ -f "$candidate" ]; then CACHED_GEM="$candidate"; break; fi
  done
  if [ -n "$CACHED_GEM" ]; then
    echo "installing sqlite3 from offline cache: $CACHED_GEM"
    gem install --install-dir "$GEM_HOME_DIR" --no-document "$CACHED_GEM"
  else
    echo "ERROR: cannot load sqlite3 and no offline sqlite3 gem cache was found." >&2
    echo "Install the sqlite3 gem into $GEM_HOME_DIR (network or a local .gem cache)." >&2
    exit 3
  fi
fi

cd "$ROOT"
ruby "$HERE/run_scenarios.rb"

echo
echo "== verify saved plan against the test DB (read-only gate re-check) =="
ruby "$HERE/recovery_plan.rb" verify \
  --db "$HERE/out/recovery_test.sqlite3" \
  --plan "$HERE/out/recovery-plan.json" | tee "$HERE/out/verify-gates.json"

A_VERSION_ID=$(ruby -rjson -e 'plan=JSON.parse(File.read(ARGV[0])); puts plan["items"][0]["target_version"]["id"]' "$HERE/out/recovery-plan.json")
echo
echo "== standalone reify preview for SEC-280-A target version $A_VERSION_ID =="
ruby "$HERE/recovery_plan.rb" reify \
  --db "$HERE/out/recovery_test.sqlite3" \
  --version-id "$A_VERSION_ID" | tee "$HERE/out/reify-preview-A.json"

C_VERSION_ID=$(ruby -rjson -e 'plan=JSON.parse(File.read(ARGV[0])); puts plan["items"][2]["target_version"]["id"]' "$HERE/out/recovery-plan.json")
echo
echo "== standalone reify preview for SEC-280-C target version $C_VERSION_ID (missing material) =="
ruby "$HERE/recovery_plan.rb" reify \
  --db "$HERE/out/recovery_test.sqlite3" \
  --version-id "$C_VERSION_ID" | tee "$HERE/out/reify-preview-C.json"

echo
echo "ALL LOCAL CHECKS COMPLETED"
