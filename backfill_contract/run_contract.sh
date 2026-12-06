#!/usr/bin/env bash
# Executable entry point for the backfill contract.
#
# Part 1 (mock) needs only Ruby + the Sequel source in this repo.
# Part 2 (SQLite replay) needs the sqlite3 CLI on PATH.
#
# All output is tee'd into evidence/ so the run itself is the audit record:
#   evidence/01_mock_output.txt    - context/hook/SQL assertions
#   evidence/02_sqlite_output.txt  - real constraint errors and row checks
#   evidence/recorded_sql.txt      - exact statements Sequel emitted
#   evidence/sqlite-run/*.db       - the actual databases each scenario left
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p evidence/sqlite-run

echo '### PART 1 — Sequel.mock: validation contexts, hooks, emitted SQL'
ruby spec/01_mock_contexts_spec.rb | tee evidence/01_mock_output.txt

echo
echo '### PART 1b — dump the exact recorded SQL from a mock commit'
ruby spec/03_recorded_sql.rb | tee evidence/recorded_sql.txt

echo
echo '### PART 2 — sqlite3 CLI replay: preview, success, racing writer'
ruby spec/02_sqlite_replay.rb | tee evidence/02_sqlite_output.txt

echo
echo '### Final rows left by the durable scenario-B database'
sqlite3 -header -column evidence/sqlite-run/b_success.db \
  'SELECT * FROM v_ledger_rows; SELECT * FROM v_approvals;' \
  | tee evidence/final_rows.txt

echo
echo 'Contract run complete. Evidence directory: evidence/'
