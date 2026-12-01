# External Report Output Policy

Shared policy for every Hindsight external report format (XLSX, SQLite, JSONL).
The same `RedactionPolicy` object drives each writer, so the spreadsheet, the
review database, and the JSONL apply identical substitutions. Code lives in
`pyhindsight/redaction.py`; the worked example is `tools/external_report.py`.

## Two audiences, two copies

| Copy | Who reads it | Personal values | Purpose |
| --- | --- | --- | --- |
| Internal SQLite database | Authorized reviewers on the controlled machine | Retained as original | Look up a raw value and join back to source artifacts |
| External report (XLSX / SQLite / JSONL) | External reviewers | Replaced by placeholders or withheld | Corroborate findings without exposing names or account paths |

The external report must still line up with the evidence. It keeps the row
number, the source category, and timestamps at the approved granularity, plus a
stable record identifier that also exists in the internal database.

## What is restricted

- **Path fields** (`profile`, `profile_path`, `source_path`, `source_item`,
  `full_path`, `target_path`, `cache_path`, ...): carry the OS account name.
  They are withheld from the external timeline. When a writer does emit a path,
  `mask_path()` keeps fixed browser/OS directory names and file roles but
  replaces the account segment and personal file names with `[REDACTED]`.
- **Identifier fields** (`name`, `username`, `account`, `email`, `login`, ...):
  collapse to `[REDACTED]`; the column is not emitted externally.
- **Free-text fields** (`value`, `data`, `message`, `title`, `field_name`,
  `cookie_name`): may contain typed personal data; redacted, never emitted.

Any field not on `ALLOWED_EXTERNAL_FIELDS` is **denied by default** and kept
only in the internal database. New artifact fields therefore cannot leak before
they are classified.

## Reconstruction is blocked everywhere

Restricted fields may not be rebuilt in a header, a summary sheet, or an
association/join column:

- `RedactionPolicy.audit_headers()` rejects any header whose label is a
  restricted field name, including renamed or summary columns.
- `RedactionPolicy.audit_rows()` scans every cell for the raw restricted values
  and raises on a match, so concatenation across columns cannot reassemble a
  name or path.
- Association columns (`record_id`, `visit_id`, `tab_id`, `window_id`, ...) hold
  only structural IDs, never names or paths.

## Time granularity

Approved granularities are `minute`, `hour`, `day`, and `none` (default
`hour`). Timestamps are truncated, never rounded, so a reported bucket always
contains the true instant. `none` omits the timestamp. Set it once on the
policy and every format inherits the same precision.

## Stable identifier and reconciliation

`stable_record_id()` hashes the record's structural fields (excluding restricted
values and row position) into `HSID-<16 hex>`. It is stable across re-sorting and
re-export and identical in the internal database and every external format, yet
cannot be brute-forced into a name. The reconciliation CSV lists, per
`record_id`, the row number, source category, external timestamp, and whether
the ID resolves in the internal database and the external spreadsheet.

## Field mapping output

The field-mapping CSV gives, for every field in the case file: its
classification, the internal database column, its external treatment, and the
external column it maps to (blank when withheld).

## Reproducing the example

```sh
python tools/external_report.py \
  --case tests/fixtures/external_report/sample_case.json \
  --out-dir tests/fixtures/external_report/out \
  --granularity hour
```

This writes, per case ID: an internal SQLite database with original values, an
external SQLite database, an external XLSX, an external JSONL, the field-mapping
CSV, and the reconciliation CSV. All three external formats are projected from
the same `external_rows`, so they carry identical redacted content. Unit tests
for the policy are in `tests/test_redaction_policy.py` and the end-to-end tool
tests in `tests/test_external_report_tool.py`.
