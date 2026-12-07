# Function gate demo

A self-contained, side-effect-free demonstration of an approval gateway for
pre-registered SQLite functions. It uses only the standard library
(`sqlite3`) and a local, temporary file-backed database; nothing is written to
the repository and the database is removed when a run finishes.

## Problem it models

- A read entry may only call a small set of pre-approved SQLite functions.
- The same function name can be registered at more than one arity, e.g.
  `tax(x)` and `tax(x, rate)`.
- Maintainers can swap an implementation, so the entry must verify the
  *actually registered* item, not just a function name.
- The old entry-point API must keep working.
- The restricted report must still run its originally approved query, while
  recognizing both a different arity and an unconfirmed replacement.

## Layout

- `errors.py` - identifiable, machine-readable denial codes
  (`UNREGISTERED_FUNCTION`, `UNCONFIRMED_ARITY`, `UNCONFIRMED_IMPLEMENTATION`).
- `sql_calls.py` - pure SQL scanner that finds `name(...)` call sites and
  their true arity, ignoring strings and nested calls.
- `ledger.py` - authoritative registry keyed by `(name, arity)`, keeping the
  live implementation id separate from the approved id, plus an append-only
  replacement log.
- `functions.py` - deterministic demo implementations with no side effects.
- `gateway.py` - registers functions on the SQLite connection, reconciles them
  against `pragma function_list`, gates queries per role, and traces which
  implementation each role executed. Also retains the legacy functional API.
- `demo_setup.py` - builds the ledger and the temporary database.
- `workflow.py` - the controlled end-to-end workflow.
- `report.py` - renders the ordinary plain-text report.

## Accounts

- `restricted` - may run the originally approved one-argument report only.
- `auditor` - may additionally use the same-name, two-argument internal audit
  function.

## Run it

```
python -m function_gate_demo
```

The committed sample output lives at `reports/function_gate_report.txt`.
Tests live in `tests/test_function_gate_demo.py`.
