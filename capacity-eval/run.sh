#!/usr/bin/env bash
# Runnable capacity & migration assessment.
# Usage: capacity-eval/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p capacity-eval/results
echo "== ruby: $(.feedback/bundle-env exec ruby -v 2>/dev/null)"
.feedback/bundle-env exec ruby capacity-eval/run_eval.rb 2>&1 | tee capacity-eval/results/transcript.txt
