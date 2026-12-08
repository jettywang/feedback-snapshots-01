#!/bin/bash
# Interleaved paired A/B: alternate baseline/patched per rep to cancel drift.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
out="task_verification/bench-interleaved.jsonl"; : > "$out"
N="${N:-6}"; MESSAGES="${MESSAGES:-200000}"; ROUNDS="${ROUNDS:-15}"
run_variant() {
  local variant="$1" rep="$2"
  cp "task_verification/vendor/$variant/msgpack/msgpack.bundle" lib/msgpack/msgpack.bundle
  LABEL="$variant-r$rep" MESSAGES="$MESSAGES" ROUNDS="$ROUNDS" \
    bash .feedback/ruby-env.sh task_verification/throughput.rb 2>/dev/null | tee -a "$out"
}
for i in $(seq 1 "$N"); do
  if [ $((i % 2)) -eq 1 ]; then run_variant base "$i"; run_variant patched "$i";
  else run_variant patched "$i"; run_variant base "$i"; fi
done
cp task_verification/vendor/patched/msgpack/msgpack.bundle lib/msgpack/msgpack.bundle
python3 - "$out" <<'PY'
import json, statistics, sys
rows=[json.loads(l) for l in open(sys.argv[1])]
def med(variant, workload, key):
    vals=[r[workload][key] for r in rows if r['label'].startswith(variant)]
    return statistics.median(vals), vals
for wl in ('recursive','plain'):
    b,_=med('base',wl,'median_msg_per_sec'); p,pv=med('patched',wl,'median_msg_per_sec')
    bb,_=med('base',wl,'best_msg_per_sec'); pp,_=med('patched',wl,'best_msg_per_sec')
    print(f"{wl:10s} median rate base={b/1000:8.1f}k patched={p/1000:8.1f}k  ratio={p/b*100:5.1f}%   "
          f"best ratio={pp/bb*100:5.1f}%")
    print(f"           patched per-rep: {[round(x/1000) for x in pv]}")
PY
