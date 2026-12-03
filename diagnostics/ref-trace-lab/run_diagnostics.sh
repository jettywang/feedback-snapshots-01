#!/usr/bin/env bash
# Reproducible check-jsonschema local-$ref diagnostic runs.
#
# Each scenario runs the real `check-jsonschema` console script in a fresh
# process with the tracer injected via PYTHONPATH (see tracer/sitecustomize.py).
# Per-run artifacts:
#   traces/<run>.jsonl     machine-readable tracer events
#   runs/<run>.cmd         exact command line (re-runnable on its own)
#   runs/<run>.stdout.log  reporter output
#   runs/<run>.stderr.log  error output (e.g. "Failure resolving $ref ...")
#   runs/<run>.exit        process exit code
#
# Usage: run_diagnostics.sh [run_id ...]   (default: every run below)
set -u -o pipefail

LABROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$LABROOT/../.." && pwd)"
CHECK="$REPO_ROOT/.venv/bin/check-jsonschema"
SCHEMA="$LABROOT/fixtures/schemas/policy.schema.json"
INST="$LABROOT/fixtures/instances"
RULES="$LABROOT/fixtures/rules"
TRACER="$LABROOT/tracer"

mkdir -p "$LABROOT/traces" "$LABROOT/runs"

restore_permissions() {
  chmod 0644 "$RULES/beta/constraint.json" "$RULES/gamma/constraint.json" 2>/dev/null || true
}
trap restore_permissions EXIT

run_case() {
  local run_id="$1"; shift
  local trace="$LABROOT/traces/${run_id}.jsonl"
  local cmd_file="$LABROOT/runs/${run_id}.cmd"

  : > "$trace"
  {
    printf 'REFTRACE_FILE=%q \\\n' "$trace"
    printf 'REFTRACE_LABEL=%q \\\n' "$run_id"
    printf 'REFTRACE_WATCH=%q \\\n' "$LABROOT/fixtures"
    printf 'PYTHONPATH=%q \\\n' "$TRACER"
    printf '%q ' "$CHECK" "$@"
    printf '\n'
  } > "$cmd_file"

  echo "==> $run_id"
  set +e
  REFTRACE_FILE="$trace" \
  REFTRACE_LABEL="$run_id" \
  REFTRACE_WATCH="$LABROOT/fixtures" \
  PYTHONPATH="$TRACER" \
    "$CHECK" "$@" \
      >"$LABROOT/runs/${run_id}.stdout.log" \
      2>"$LABROOT/runs/${run_id}.stderr.log"
  local code=$?
  set -e
  echo "$code" > "$LABROOT/runs/${run_id}.exit"
  echo "    exit=$code  events=$(wc -l < "$trace" | tr -d ' ')"
}

# Baseline, single process, three instances across two different directories
# that contain the same-named constraint.json (alpha + beta).
run_case run-01-baseline \
  --schemafile "$SCHEMA" --verbose \
  "$INST/alpha-1.json" "$INST/alpha-2.json" "$INST/beta-1.json"

# Exact same command a second time: proves the in-memory ref cache does not
# survive across processes (local refs have no disk cache; every process is cold).
run_case run-02-rerun-cold \
  --schemafile "$SCHEMA" --verbose \
  "$INST/alpha-1.json" "$INST/alpha-2.json" "$INST/beta-1.json"

# Normal validation failure: the report only names the rule location;
# the trace records which constraint file actually supplied that rule.
run_case run-03-normal-failure \
  --schemafile "$SCHEMA" --verbose \
  "$INST/beta-bad.json"

# An actually-entered reference becomes unreadable (mode 000). beta-1 selects
# the beta branch, so ../rules/beta/constraint.json is genuinely opened and fails.
restore_permissions
chmod 000 "$RULES/beta/constraint.json"
run_case run-04-entered-ref-unreadable \
  --schemafile "$SCHEMA" --traceback-mode full --verbose \
  "$INST/beta-1.json"
restore_permissions

# Same unreadable file, but every instance routes to other branches: the gamma
# constraint exists on disk yet is never evaluated, and its mode must not matter.
chmod 000 "$RULES/gamma/constraint.json"
run_case run-05-unentered-ref-ignored \
  --schemafile "$SCHEMA" --verbose \
  "$INST/alpha-1.json" "$INST/beta-1.json"
restore_permissions

# Positive control: enter the gamma branch while its file is readable to prove
# the branch and file are valid; then repeat while unreadable to prove the
# PermissionError is specifically a consequence of the branch being evaluated.
run_case run-06a-gamma-readable \
  --schemafile "$SCHEMA" --verbose \
  "$INST/gamma-1.json"
chmod 000 "$RULES/gamma/constraint.json"
run_case run-06b-gamma-unreadable \
  --schemafile "$SCHEMA" --traceback-mode full --verbose \
  "$INST/gamma-1.json"
restore_permissions

echo
echo "All runs complete. Artifacts under:"
echo "  $LABROOT/traces (JSONL events)"
echo "  $LABROOT/runs   (commands, outputs, exit codes)"
