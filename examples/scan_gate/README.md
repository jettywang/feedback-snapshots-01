# Pipenv scan gate — process-double demo and upper-layer adapter

This directory is the companion implementation for
[`docs/scan-gate-integration.md`](../../docs/scan-gate-integration.md).
It demonstrates, against the **unmodified** `pipenv check --scan` entry
chain, how a CI release gate can recognise both facts at once:

- **findings**: affected dependency entries are present (or absent/unknown);
- **coverage**: the scanner's returned records cover the independently known
  dependency scope (`Pipfile.lock`), or coverage is partial / unprovable / not run.

## Files

- `scan_gate.py` — stdlib-only upper-layer adapter. Runs the real entry
  (`python -m pipenv check --scan --system --output json`), preserves the
  tool's exit code / stderr / `report_meta`, builds the known scope from
  `Pipfile.lock`, normalises Safety JSON shapes, reconciles the reported
  scanned inventory, and writes a structured verdict JSON with stable reason
  codes. Strict policy exits `0` on pass and `1` on block.
- `decision_table.json` — machine-readable form of the adoption decision table.
- `fake_safety/` — minimal offline **process double** for `python -m safety`.
  Injected via `PYTHONPATH`; scenario selected by `SCAN_DOUBLE_SCENARIO`;
  every argv is logged to `SCAN_DOUBLE_LOG`.
- `demo.py` — builds 12 fixture projects/scenarios, runs the adapter end to
  end, asserts the expected axes and reason codes, and prints the table.
- `demo-output.txt` — captured transcript of the last successful demo run.
- `runs/<scenario>/` — per-scenario evidence: `verdict.json`, raw entry
  stdout/stderr, adapter streams, and the double's argv log.

## Run the demo

```sh
# From the repository root (the workspace .venv already has pipenv installed)
.venv/bin/python examples/scan_gate/demo.py
```

The demo is fully offline; no real Safety or network access is needed.
Fixture projects are created under `$TMPDIR/pipenv-scan-gate-demo`;
evidence is written under `examples/scan_gate/runs/`.

## Use the adapter in CI

```sh
python examples/scan_gate/scan_gate.py \
  --project-dir "$GITHUB_WORKSPACE" \
  --verdict-out scan-gate-verdict.json \
  --policy strict
# exit 0 = gate pass; exit 1 = block (see verdict.gate.reason_codes)
```

See `docs/scan-gate-integration.md` for the entry-code mapping, the full
decision table, the GitHub Actions snippet, and the branches where coverage
still cannot be proven.

## Unit tests for the classifier

```sh
.venv/bin/python -m pytest -q -o addopts= tests/unit/test_scan_gate_adapter.py
```
