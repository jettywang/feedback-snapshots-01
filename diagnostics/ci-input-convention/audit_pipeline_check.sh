#!/usr/bin/env bash
# Reference intake front-door for the group security review program (FB-58399).
#
# It encodes the group-approved Azure Pipelines input convention, mirrored from
# the project's own pre-commit hook entry (.pre-commit-hooks.yaml, check-azure-pipelines):
#   check-jsonschema --builtin-schema vendor.azure-pipelines \
#       --data-transform azure-pipelines --regex-variant nonunicode <record>
#
# The three intake channels from the incident are handled explicitly so that
# format selection and the transform stage are never left to accidental defaults:
#
#   audit_pipeline_check.sh extless  <path>          # extensionless workspace original (YAML)
#   audit_pipeline_check.sh explicit <path> [format] # explicit --force-filetype override
#   audit_pipeline_check.sh stdin    [format]        # CI pipe on stdin (default YAML)
#
# Auto-detection is untouched for normally-named files (the parser still uses
# identify_filetype's extension map); the per-channel flag only supplies the
# missing decision for names/streams that carry no usable extension.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CJ="${CHECK_JSONSCHEMA_BIN:-$ROOT/.venv/bin/check-jsonschema}"

SCHEMA_ARGS=(--builtin-schema vendor.azure-pipelines --data-transform azure-pipelines --regex-variant nonunicode)

channel="${1:-}"; shift || true

case "$channel" in
  extless)
    path="${1:?usage: audit_pipeline_check.sh extless <record-path>}"; shift
    # No extension -> path_to_type falls back to --default-filetype (stock: json).
    # Group convention: these original records are YAML, so declare the default.
    exec "$CJ" "${SCHEMA_ARGS[@]}" --default-filetype yaml "$@" "$path"
    ;;
  explicit)
    path="${1:?usage: audit_pipeline_check.sh explicit <record-path> [format]}"; shift
    fmt="${1:-yaml}"; shift || true
    # Explicit override wins over extension detection (ParserSet.get: force first).
    exec "$CJ" "${SCHEMA_ARGS[@]}" --force-filetype "$fmt" "$@" "$path"
    ;;
  stdin)
    fmt="${1:-yaml}"; shift || true
    # The CLI names the stdin stream "-" (BinaryFileInput); it has no extension,
    # so the format must be supplied via --default-filetype.
    exec "$CJ" "${SCHEMA_ARGS[@]}" --default-filetype "$fmt" "$@" -
    ;;
  *)
    echo "usage: $0 {extless <path> | explicit <path> [format] | stdin [format]} [extra check-jsonschema args...]" >&2
    exit 2
    ;;
esac
