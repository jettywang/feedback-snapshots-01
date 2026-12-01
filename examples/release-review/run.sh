#!/bin/sh
set -eu
cd "$(dirname "$0")"
ROOT=$(pwd)
WHEELS="$ROOT/../../tests/test_data/minimal_wheels"
rm -rf .cache app-a/trace.json app-a/review.txt app-b/trace.json app-b/review.txt
mkdir -p .cache
(
  cd app-a
  python -m piptools compile --review-application app-a \
    --review-trace ../app-a/trace.json --review-output ../app-a/review.txt \
    --cache-dir ../.cache \
    --no-header --no-emit-options --no-annotate \
    --no-index --find-links "$WHEELS" \
    application.in --output-file ../app-a/requirements.txt
)
(
  cd app-b
  python -m piptools compile --review-application app-b \
    --review-trace ../app-b/trace.json --review-output ../app-b/review.txt \
    --cache-dir ../.cache \
    --no-header --no-emit-options --no-annotate \
    --no-index --find-links "$WHEELS" \
    -c constraints.txt \
    application.in --output-file ../app-b/requirements.txt
)
diff app-a/requirements.txt app-b/requirements.txt
python -m piptools review --trace app-a/trace.json --trace app-b/trace.json
