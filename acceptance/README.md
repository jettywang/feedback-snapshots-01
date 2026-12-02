# Supplier JUnit DLP boundary — end-to-end acceptance

This directory contains the runnable evidence chain for the per-instance /
per-phase JUnit export redaction refactor in `src/_pytest/junitxml.py` +
`src/_pytest/junit_redaction.py` (extension point: the
`pytest_junit_export_authorize` hook in `src/_pytest/hookspec.py`).

## Run

From the repository root (use the project virtualenv):

```sh
.venv/bin/python acceptance/run_acceptance.py
# or
./acceptance/run_acceptance.sh
```

The runner:

1. cleans `acceptance/out/`;
2. runs `acceptance/suite/test_dlp_chain.py` with the real pytest JUnit
   consumer (`--junitxml=acceptance/out/public-supplier.xml`,
   `junit_logging=all`) and three local plugins from `acceptance/dlp_chain/`:
   - `authorization_plugin.py` — loads `supplier-grant.json` and returns a
     fresh `ReportExportDecision` for **every concrete TestReport instance**
     via `pytest_junit_export_authorize`;
   - `audit_plugin.py` — the internal auditor: snapshots every original
     report to `audit-before.jsonl` while reports flow (before the public
     write), re-snapshots the same objects in a `trylast`
     `pytest_sessionfinish` after the public XML is written
     (`audit-after.jsonl`), and replays the reports through an unredacted
     `LogXML` to produce `internal-audit.xml`;
   - `retry_plugin.py` — retries the `retry_once`-marked same-nodeid case once
     through `_pytest.runner.runtestprotocol`, creating new report
     instances for the same nodeid;
3. runs `dlp_chain/verify.py`, which parses the two XML materials plus the
   JSONL instance/decision records, compares report instances, failure
   statistics and actual public fields, writes `out/comparison.json`, and
   exits non-zero unless every check passes.

The scenario intentionally ends with failures (exit code 1 from pytest); the
verifier verdict is the gate.

## Scenario covered

- `test_supplier_order[alpha]` / `[beta]` — two parameter instances sharing the
  display name `test_supplier_order`, each with distinct call/teardown secrets;
  each stacks a business assertion failure (`call`) with a fixture cleanup
  failure (`teardown`), producing two `<testcase>` nodes per parameter.
- `test_retry_same_name` — same nodeid executed twice: attempt 1 stacks a call
  failure with a teardown failure; attempt 2 passes but emits new
  attempt-scoped secrets whose sections accumulate on the same item and land
  in the final testcase's merged capture blob.
- `setup` captures carry `PUBLIC-SETUP-TRACE-*` and stay public; `call` and
  `teardown` secrets are replaced by `[REDACTED_CALL]` /
  `[REDACTED_TEARDOWN]` in every public position: the `message` attribute,
  the `<failure>`/`<error>` element text (including traceback locals), and
  `system-out`/`system-err`/log nodes.

## Materials in `out/` after a run

| File | Producer | Meaning |
| --- | --- | --- |
| `public-supplier.xml` | built-in JUnit `LogXML` + authorization hook | supplier-facing, redacted |
| `internal-audit.xml` | audit plugin's unredacted `LogXML` replay | complete raw JUnit through the real chain |
| `audit-before.jsonl` | audit plugin `pytest_runtest_logreport` | full per-instance snapshots before public write |
| `audit-after.jsonl` | audit plugin `trylast sessionfinish` | same objects re-snapshotted after public write |
| `audit-instance-index.json` | audit plugin | instance ids/hashes + public XML artifact hash |
| `authorization-decisions.jsonl` | authorization plugin | one fresh decision per report object id |
| `comparison.json` | verifier | all checks and details |
| `pytest-console.log` | runner | full pytest console output |

The focused repository tests for the refactor live in
`testing/test_junit_redaction.py` (unit boundary tests plus pytester
end-to-end tests for the stacked, parametrized, rerun and no-policy paths).
