#!/bin/bash
# Interleaved paired A/B throughput: alternate pristine vs patched bundle per
# rep so host load drift cancels. The -I dirs contain only
# msgpack/msgpack.bundle; the workspace lib provides the Ruby sources.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUBY=/opt/homebrew/opt/ruby@3.3/bin/ruby
[ -x "$RUBY" ] || RUBY="$(dirname "$(command -v ruby)")/ruby"
export GEM_HOME="$ROOT/.venv/gems"
export GEM_PATH="$GEM_HOME"
export PATH="$(dirname "$RUBY"):$GEM_HOME/bin:$PATH" LC_ALL=en_US.UTF-8
M="${MESSAGES:-20000}"; R="${ROUNDS:-5}"; REPS="${REPS:-5}"
AB="${TMPDIR:-/tmp}/msgpack-ab"; mkdir -p "$AB/pristine/msgpack" "$AB/fixed/msgpack"
cp "$TMPDIR/msgpack-pristine.bundle" "$AB/pristine/msgpack/msgpack.bundle"
cp "$TMPDIR/fixed-v3.bundle" "$AB/fixed/msgpack/msgpack.bundle"
echo "rep,variant,stream_median_rec_s,stream_best_rec_s,oneshot_median_rec_s"
for i in $(seq 1 "$REPS"); do
  for variant in pristine fixed; do
    out="$AB/$variant-$i.json"; err="$AB/$variant-$i.err"
    LABEL="$variant-r$i" MESSAGES="$M" ROUNDS="$R" "$RUBY" \
      -I "$AB/$variant" -I "$ROOT/lib" "$ROOT/task_verification/throughput.rb" >"$out" 2>"$err"
    rc=$?
    REP="$i" VAR="$variant" RC="$rc" OUT="$out" python3 - <<'PY'
import json, os
try:
    d=json.load(open(os.environ['OUT'])); s=d['streaming']; o=d['oneshot']
    print(f"{os.environ['REP']},{os.environ['VAR']},{s['median_rec_per_sec']},{s['best_rec_per_sec']},{o['median_rec_per_sec']}")
except Exception as e:
    print(f"{os.environ['REP']},{os.environ['VAR']},ERROR rc={os.environ['RC']} {e}")
PY
  done
done
