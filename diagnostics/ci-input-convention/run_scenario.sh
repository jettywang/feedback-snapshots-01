#!/usr/bin/env bash
# FB-58399 reproduction: same Azure pipeline config group delivered through
# (1) extensionless workspace file, (2) explicit format override, (3) CI stdin.
# Every route is executed through the REAL check-jsonschema CLI and through the
# stage/shape tracer. Evidence lands in evidence/ (raw CLI JSON + trace JSON).
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
D="$SCRIPT_DIR"
E="$D/evidence"
T="$E/traces"
CJ="$ROOT/.venv/bin/check-jsonschema"
PY="$ROOT/.venv/bin/python"
PROBE="$D/probe/input_stage_trace.py"
CFG="$D/configs"
REC="$D/records"
SCHEMA_ARGS=(--builtin-schema vendor.azure-pipelines --regex-variant nonunicode)

rm -rf "$E"
mkdir -p "$T"

write_argv() { # id, then argv...
  local id="$1"; shift
  printf '%s ' "$@" > "$E/cli-$id.argv"
  printf '\n' >> "$E/cli-$id.argv"
}

run_cli_file() { # id instance_path -- extra CLI args after --? use: id path; remaining args in CLI_EXTRA array via globals
  local id="$1" path="$2"; shift 2
  write_argv "$id" "$CJ" -o json "${SCHEMA_ARGS[@]}" "$@" "$path"
  "$CJ" -o json "${SCHEMA_ARGS[@]}" "$@" "$path" >"$E/cli-$id.json" 2>"$E/cli-$id.err"
  echo $? > "$E/cli-$id.exit"
}

run_cli_stdin() { # id payload_path; extra args...
  local id="$1" payload="$2"; shift 2
  write_argv "$id" "$CJ" -o json "${SCHEMA_ARGS[@]}" "$@" -
  "$CJ" -o json "${SCHEMA_ARGS[@]}" "$@" - < "$payload" >"$E/cli-$id.json" 2>"$E/cli-$id.err"
  echo $? > "$E/cli-$id.exit"
}

run_probe_file() { # id route label path ; probe args passed via PROBE_EXTRA
  local id="$1" route="$2" label="$3" path="$4"; shift 4
  "$PY" "$PROBE" --route "$route" --label "$label" --source file \
    --path "$path" "$@" --out "$T/$id.json"
}

run_probe_stdin() { # id route label payload ; probe args...
  local id="$1" route="$2" label="$3" payload="$4"; shift 4
  "$PY" "$PROBE" --route "$route" --label "$label" --source stdin \
    "$@" --out "$T/$id.json" < "$payload"
}

echo "== Route 01: extensionless file, stock default-filetype=json + transform flag =="
run_cli_file 01-extless-auto "$REC/security-gate.record" --data-transform azure-pipelines
run_probe_file 01-extless-auto R1-extless-auto "extensionless file / auto-detect defaults" \
  "$REC/security-gate.record" --default-filetype json --transform azure-pipelines

echo "== Route 02: extensionless file, approved convention --default-filetype yaml + transform =="
run_cli_file 02-extless-default-yaml "$REC/security-gate.record" \
  --data-transform azure-pipelines --default-filetype yaml
run_probe_file 02-extless-default-yaml R1b-extless-approved "extensionless file / default yaml convention" \
  "$REC/security-gate.record" --default-filetype yaml --transform azure-pipelines

echo "== Route 03: extensionless file, explicit --force-filetype yaml + transform =="
run_cli_file 03-explicit-force-yaml "$REC/security-gate.record" \
  --data-transform azure-pipelines --force-filetype yaml
run_probe_file 03-explicit-force-yaml R2-explicit-force "explicit --force-filetype yaml override" \
  "$REC/security-gate.record" --force-filetype yaml --transform azure-pipelines

echo "== Route 04: named .yaml file via the group hook convention (extension auto + transform) =="
run_cli_file 04-named-yaml-hook "$REC/security-gate.yaml" --data-transform azure-pipelines
run_probe_file 04-named-yaml-hook R2b-named-yaml "azure-pipelines.yaml hook convention" \
  "$REC/security-gate.yaml" --default-filetype json --transform azure-pipelines

echo "== Route 05: CI stdin, convention --default-filetype yaml + transform =="
run_cli_stdin 05-stdin-ci-convention "$CFG/security-gate-each.yaml" \
  --data-transform azure-pipelines --default-filetype yaml
run_probe_stdin 05-stdin-ci-convention R3-stdin-approved "stdin / CI yaml+transform convention" \
  "$CFG/security-gate-each.yaml" --default-filetype yaml --transform azure-pipelines

echo "== Route 06: CI stdin, stock default-filetype=json + transform flag (convention missing) =="
run_cli_stdin 06-stdin-stock-json "$CFG/security-gate-each.yaml" --data-transform azure-pipelines
run_probe_stdin 06-stdin-stock-json R3a-stdin-stock "stdin / stock json default" \
  "$CFG/security-gate-each.yaml" --default-filetype json --transform azure-pipelines

echo "== Route 07: CI stdin, yaml parsed but transform NOT selected (parse success != approved transform) =="
run_cli_stdin 07-stdin-yaml-no-transform "$CFG/security-gate-each.yaml" --default-filetype yaml
run_probe_stdin 07-stdin-yaml-no-transform R3b-stdin-no-transform "stdin / yaml only, identity transform" \
  "$CFG/security-gate-each.yaml" --default-filetype yaml

echo "== Route 08: named .yaml parsed without transform (same witness on file channel) =="
run_cli_file 08-named-yaml-no-transform "$REC/security-gate.yaml"
run_probe_file 08-named-yaml-no-transform R2c-named-no-transform "named yaml / no transform" \
  "$REC/security-gate.yaml" --default-filetype json

echo "== Group batch 09: all extensionless records, corrected convention =="
write_argv 09-group-extless-corrected "$CJ" -o json "${SCHEMA_ARGS[@]}" \
  --data-transform azure-pipelines --default-filetype yaml "$REC"/security-gate.record "$REC"/steps-if.record "$REC"/plain-build.record
"$CJ" -o json "${SCHEMA_ARGS[@]}" --data-transform azure-pipelines --default-filetype yaml \
  "$REC"/security-gate.record "$REC"/steps-if.record "$REC"/plain-build.record \
  >"$E/cli-09-group-extless-corrected.json" 2>"$E/cli-09-group-extless-corrected.err"
echo $? > "$E/cli-09-group-extless-corrected.exit"

echo "== Group batch 10: all extensionless records, stock defaults (auto -> json) =="
write_argv 10-group-extless-stock "$CJ" -o json "${SCHEMA_ARGS[@]}" \
  --data-transform azure-pipelines "$REC"/security-gate.record "$REC"/steps-if.record "$REC"/plain-build.record
"$CJ" -o json "${SCHEMA_ARGS[@]}" --data-transform azure-pipelines \
  "$REC"/security-gate.record "$REC"/steps-if.record "$REC"/plain-build.record \
  >"$E/cli-10-group-extless-stock.json" 2>"$E/cli-10-group-extless-stock.err"
echo $? > "$E/cli-10-group-extless-stock.exit"

echo "== Group batch 11: all extensionless records, explicit force yaml =="
write_argv 11-group-explicit-force "$CJ" -o json "${SCHEMA_ARGS[@]}" \
  --data-transform azure-pipelines --force-filetype yaml "$REC"/security-gate.record "$REC"/steps-if.record "$REC"/plain-build.record
"$CJ" -o json "${SCHEMA_ARGS[@]}" --data-transform azure-pipelines --force-filetype yaml \
  "$REC"/security-gate.record "$REC"/steps-if.record "$REC"/plain-build.record \
  >"$E/cli-11-group-explicit-force.json" 2>"$E/cli-11-group-explicit-force.err"
echo $? > "$E/cli-11-group-explicit-force.exit"

echo "== Group stdin 12: each group record piped through the CI convention =="
for name in security-gate-each steps-if-expression plain-build; do
  cid="12-stdin-group-${name}"
  run_cli_stdin "$cid" "$CFG/${name}.yaml" --data-transform azure-pipelines --default-filetype yaml
  run_probe_stdin "$cid" "R3-group-${name}" "stdin group ${name}" \
    "$CFG/${name}.yaml" --default-filetype yaml --transform azure-pipelines
done

echo "== Text-reporter captures for the headline routes =="
"$CJ" --builtin-schema vendor.azure-pipelines --data-transform azure-pipelines --regex-variant nonunicode \
  "$REC/security-gate.record" >"$E/text-01-extless-auto.txt" 2>&1; echo $? > "$E/text-01.exit"
"$CJ" --builtin-schema vendor.azure-pipelines --data-transform azure-pipelines --regex-variant nonunicode \
  --force-filetype yaml "$REC/security-gate.record" >"$E/text-03-explicit-force.txt" 2>&1; echo $? > "$E/text-03.exit"
cat "$CFG/security-gate-each.yaml" | "$CJ" --builtin-schema vendor.azure-pipelines --data-transform azure-pipelines \
  --regex-variant nonunicode --default-filetype yaml - >"$E/text-05-stdin-convention.txt" 2>&1; echo $? > "$E/text-05.exit"
cat "$CFG/security-gate-each.yaml" | "$CJ" --builtin-schema vendor.azure-pipelines --regex-variant nonunicode \
  --default-filetype yaml - >"$E/text-07-stdin-no-transform.txt" 2>&1; echo $? > "$E/text-07.exit"

"$PY" "$D/probe/aggregate.py" --evidence "$E" --out "$E/summary.json"
echo "== done. evidence in $E =="
