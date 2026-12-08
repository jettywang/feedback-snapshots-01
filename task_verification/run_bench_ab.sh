#!/bin/bash
# A/B throughput comparison: pristine upstream baseline bundle vs the patched
# bundle, both loaded through the canonical .feedback/ruby-env.sh runner with
# the workspace Ruby sources on -I lib.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
out="task_verification/bench-results.jsonl"
: > "$out"

# Ensure the patched bundle is the freshly built one.
( cd ext/msgpack && make >/dev/null 2>&1 )
cp ext/msgpack/msgpack.bundle task_verification/vendor/patched/msgpack/msgpack.bundle
mkdir -p task_verification/vendor/base/msgpack
if [ ! -f task_verification/vendor/base/msgpack/msgpack.bundle ]; then
  wt="${TMPDIR:-/tmp}/mp-baseline-bench"
  rm -rf "$wt"
  git worktree add --detach "$wt" HEAD >/dev/null 2>&1
  ( cd "$wt/ext/msgpack" && /opt/homebrew/opt/ruby@3.3/bin/ruby extconf.rb >/dev/null 2>&1 && make -j4 >/dev/null 2>&1 )
  cp "$wt/ext/msgpack/msgpack.bundle" task_verification/vendor/base/msgpack/msgpack.bundle
fi

MESSAGES="${MESSAGES:-100000}" ROUNDS="${ROUNDS:-11}"
for variant in base patched; do
  for rep in 1 2 3; do
    cp "task_verification/vendor/$variant/msgpack/msgpack.bundle" lib/msgpack/msgpack.bundle
    LABEL="$variant-rep$rep" MESSAGES="$MESSAGES" ROUNDS="$ROUNDS" \
      bash .feedback/ruby-env.sh task_verification/throughput.rb 2>/dev/null \
      | tee -a "$out"
  done
done
cp task_verification/vendor/patched/msgpack/msgpack.bundle lib/msgpack/msgpack.bundle
echo "wrote $out; restored patched bundle in lib/msgpack/msgpack.bundle"
