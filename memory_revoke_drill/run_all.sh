#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
python_driver="${PYTHON:-.venv/bin/python}"

mkdir -p memory_revoke_drill/results
for backend in asyncio trio; do
    "$python_driver" memory_revoke_drill/drill.py "$backend" \
        > "memory_revoke_drill/results/${backend}.json" \
        2> "memory_revoke_drill/results/${backend}.err.txt"
done
echo "results written to memory_revoke_drill/results/"
