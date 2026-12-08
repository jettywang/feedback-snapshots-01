#!/usr/bin/env bash
# Live Redis Streams cutover, run inside the lab fixture.
# Two peers share one experiment network:
#   peer 0 = continuous producer (dual-write -> new-only)
#   peer 1 = old/new consumers, blackout, cutover, reaper, audit, benchmark
set -euo pipefail
cd "$(dirname "$0")"
python3 lab_cutover.py
