#!/usr/bin/env sh
# Acceptance runner for the compiled-cache on-call mitigation.
#
# Runs the single-process benchmark (2,000 distinct short queries + one long
# cursor, two in-process adjustments) and classifies where time goes.
#
# On Linux with perf privileges the process is wrapped with
# `perf record --call-graph dwarf`.  Native frames split cleanly into
# database wait (libsqlite3 / psycopg symbols such as sqlite3VdbeExec) versus
# the CPython interpreter (_PyEval_EvalFrameDefault).  CPython does not
# expose Python-level function names to stock perf, so the SQLAlchemy
# compiler-vs-DBAPI naming comes from the benchmark's built-in stack sampler,
# which is emitted in the JSON for every phase.  Where perf is unavailable
# (e.g. macOS) the built-in sampler is the sole source and strace is offered
# as a syscall-level cross-check.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PYTHON=${PYTHON:-python3}
RESULTS_DIR=${RESULTS_DIR:-"$HERE/results"}
mkdir -p "$RESULTS_DIR"
STAMP=$(date +%Y%m%d-%H%M%S)
JSON_OUT="$RESULTS_DIR/acceptance-$STAMP.json"
PERF_DATA="$RESULTS_DIR/perf-$STAMP.data"

if command -v perf >/dev/null 2>&1; then
    echo "== perf record (dwarf call graph) -> $PERF_DATA =="
    perf record -F 999 --call-graph dwarf -o "$PERF_DATA" -- \
        "$PYTHON" "$HERE/lab_benchmark.py" --json-out "$JSON_OUT"

    echo "== perf: database wait (native DB library) vs interpreter =="
    perf report -i "$PERF_DATA" --stdio --no-children 2>/dev/null |
        awk '
            /libsqlite3|libpq|psycopg|oracledb|odbc/ { db += $1; gsub("%","",db) }
            /python3\.[0-9]+/ { py += $1 }
            END {
                printf "native database samples: %.2f%%\n", db
                printf "CPython interpreter samples (incl. compiler): %.2f%%\n", py
            }'
    echo "top database-wait symbols:"
    perf report -i "$PERF_DATA" --stdio --no-children 2>/dev/null |
        grep -E 'libsqlite3|libpq|psycopg' | head -5 || true
else
    echo "perf not available on $(uname -s); using built-in sampler only"
    "$PYTHON" "$HERE/lab_benchmark.py" --json-out "$JSON_OUT"
    if command -v strace >/dev/null 2>&1; then
        echo "strace cross-check, e.g.:"
        echo "  strace -f -c -e trace=read,write,futex $PYTHON $HERE/lab_benchmark.py"
    fi
fi

echo "== per-phase compile vs database wait (event timing + sampler) =="
"$PYTHON" - "$JSON_OUT" <<'PY'
import json
import sys

data = json.load(open(sys.argv[1]))
for phase in data["phases"]:
    print(
        phase["phase"],
        "compile=%.4fs" % phase["compile_seconds"],
        "db_wait=%.4fs" % phase["db_wait_seconds"],
        "noisy_compiles=%s" % phase["noisy_compile_events"],
        "samples=%s" % phase["stack_samples"],
        "cache_size=%s" % phase["cache_size"],
        "rss_growth=%.2fMiB" % phase["rss_growth_mib"],
        "p99=%.4fms" % phase["healthy_p99_ms"],
    )
checks = data["assertions"]
failed = [name for name, ok in checks.items() if ok is False]
print("ASSERTIONS:", "ALL PASSED" if not failed else "FAILED " + ", ".join(failed))
sys.exit(1 if failed else 0)
PY
