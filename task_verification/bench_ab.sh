#!/bin/bash
# Interleaved A/B throughput comparison: fixed workspace extension vs the
# pristine baseline bundle preserved in task_verification/msgpack-pristine.bundle.
# Both variants run as separate processes with explicit -I order so the
# selected msgpack.bundle is the only difference.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUBY_BIN=/opt/homebrew/opt/ruby@3.3/bin/ruby
[ -x "$RUBY_BIN" ] || RUBY_BIN="$(command -v ruby)"
ROUNDS="${MP_ROUNDS:-7}"
ITERS="${MP_ITERS:-200000}"
OUT="$ROOT/task_verification/bench-interleaved.jsonl"
: > "$OUT"

run_variant() {
  local variant="$1"; local round="$2"; shift 2
  local loadpath=("-I" "$ROOT/lib")
  if [ "$variant" = "pristine" ]; then
    loadpath=("-I" "$ROOT/task_verification/shadow-pristine" "-I" "$ROOT/lib")
  fi
  MP_VARIANT="$variant" MP_ROUND="$round" MP_ITERS="$ITERS" \
    "$RUBY_BIN" "${loadpath[@]}" "$ROOT/task_verification/throughput.rb" >> "$OUT"
}

for r in $(seq 1 "$ROUNDS"); do
  # Alternate order each round to cancel drift.
  if [ $((r % 2)) -eq 1 ]; then
    run_variant pristine "$r"
    run_variant fixed "$r"
  else
    run_variant fixed "$r"
    run_variant pristine "$r"
  fi
  echo "round $r done" >&2
done

"$RUBY_BIN" - "$OUT" "$ROOT/task_verification/bench-ab-summary.txt" <<'RUBY'
require 'json'
rows = File.readlines(ARGV[0]).map { |l| JSON.parse(l) }
lines = []
lines << "workload | variant | median ops/s | min | max | fixed/pristine median ratio"
by = rows.group_by { |r| r['workload'] }
all_ok = true
by.each do |wl, rs|
  stats = rs.group_by { |r| r['variant'] }.transform_values { |a| a.map { |r| r['ops_per_sec'] }.sort }
  med = ->(a) { a[a.size / 2] }
  p_med = med.call(stats['pristine'] || [0])
  f_med = med.call(stats['fixed'] || [0])
  ratio = p_med > 0 ? f_med.to_f / p_med : 0.0
  all_ok = false if wl.include?('header_items') && ratio < 0.90
  lines << format('%s | pristine | %d | %d | %d |', wl, p_med, (stats['pristine']||[0]).first, (stats['pristine']||[0]).last)
  lines << format('%s | fixed    | %d | %d | %d | %.4f %s', wl, f_med, (stats['fixed']||[0]).first, (stats['fixed']||[0]).last, ratio, ratio >= 0.90 ? 'PASS(>=0.90)' : 'FAIL(<0.90)')
end
summary = lines.join("\n") + "\n"
File.write(ARGV[1], summary)
puts summary
exit(all_ok ? 0 : 1)
RUBY
