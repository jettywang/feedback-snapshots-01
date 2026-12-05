#!/usr/bin/env sh
# Re-run the generation-change failure/recovery drill.
# Usage: ./drills/reload_generation/run.sh [log_dir]
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec ruby "$SCRIPT_DIR/run_drill.rb" "$@"
