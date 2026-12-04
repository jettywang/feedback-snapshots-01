#!/usr/bin/env bash
# Regenerate the incident evidence bundle using only the local provider.
# No network access and no real publishing configuration are involved.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RUBY_BIN="${RUBY:-ruby}"

cd "${REPO_ROOT}"

echo "== Side 1/2: global subscription path (same canonical event) =="
"${RUBY_BIN}" incident-repro/reproduce_subscription_routing.rb \
  --side=global --out=incident-repro/evidence/side-global

echo "== Side 2/2: client subscription path, two domains sharing one provider =="
"${RUBY_BIN}" incident-repro/reproduce_subscription_routing.rb \
  --side=client --out=incident-repro/evidence/side-client

echo "== Full suite: both sides plus the three required conditions =="
"${RUBY_BIN}" incident-repro/reproduce_subscription_routing.rb all \
  2>&1 | tee incident-repro/evidence/console-all.log

echo
echo "Evidence written under incident-repro/evidence/"
echo "Main report: incident-repro/evidence/REPORT.md"
