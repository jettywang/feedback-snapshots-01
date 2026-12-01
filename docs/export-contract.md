# Source-scoped shared export contract

When a PDF's structured extraction is handed to an external reviewer, the
recipient usually needs only the **announcement text** and the **page
structure**. Document-level `metadata` (for example a placeholder `Author`)
and page-level **annotations / private notes** are internal sources and must
not ride along in the public export.

`pdfplumber` keeps its general extraction surface complete — `PDF.metadata`,
`PDF.annots`, `Page.annots`, `Page.extract_text()`, and the legacy
`PDF.to_csv()` / `PDF.to_json()` serializers behave exactly as before. The
source-scoped contract is an additional **export boundary** implemented in
[`pdfplumber/export.py`](../pdfplumber/export.py), exposed via
`PDF.shared_export(...)` and the `pdfplumber` CLI's `--profile` flag.

## Sources and profiles

Every exported field belongs to a provenance source:

| Source | Scope | Contents | `public` | `internal` |
|---|---|---|---|---|
| `text` | page | `Page.extract_text()` — the announcement body | included | included |
| `structure` | page | `page_number`, `width`, `height`, `rotation` | included | included |
| `metadata` | document-global | `PDF.metadata` (the Info dictionary, e.g. `Author`) | withheld | included |
| `annotations` | page-level | parsed `Page.annots` (`title`, `contents`, `uri`, geometry, subtype) | withheld | included |
| `diagnostics` | run | processing ledger with source decisions and locators | summary in payload; full ledger in report file | full ledger embedded |

Two authorization profiles are available:

- `public` — external handoff. The actual columns/fields are restricted to
  `page_number, width, height, rotation, text` for both output formats.
  `page_number` is always the first column/field and is never dropped.
- `internal` — internal retention and authorized review. The JSON export
  additionally contains the global `metadata`, every page's `annotations`,
  and the full `diagnostics` ledger. The CSV form is a flat long-format table
  with `record_type` rows (`page`, `annot`, `metadata`) and an explicit column
  plan covering all sources.

The same boundary is used for every format: the column plan is computed per
`(profile, format)` by `column_plan(profile, format)`, and the processing
report records the exact `columns` that were emitted.

## Processing report (queryable result)

Each export run builds a `ProcessingReport` (a plain JSON-able dict). It
records:

- contract/tool version, profile, format and the emitted column plan;
- the source document name and SHA-256 (when opened from a path);
- per-source decisions (`included` / `withheld`), counts and field lists;
- page-locatable annotation entries: `page_number`, `annot_index`, `subtype`,
  and presence flags for `title`/`contents`/`uri` — **never** the private
  note values in the ledger;
- a `withheld_fields` ledger entry for every field excluded by the profile;
- an explicit `annotations.result` of `present` or
  `no_annotation_material`, plus `empty_sources`.

The report is written next to the export (or to `--report`), so the processing
result can be looked up after the fact — including for PDFs that contain no
annotation material at all:

```python
from pdfplumber.export import load_processing_report

report = load_processing_report("out/announcement-clean.public.json.report.json")
assert report["sources"]["annotations"]["count"] == 0
assert report["sources"]["annotations"]["result"] == "no_annotation_material"
```

## Python API

```python
import pdfplumber
from pdfplumber.export import write_contract_export

with pdfplumber.open("announcement-a.pdf") as pdf:
    # In-memory bundle (CSV text or JSON document + report)
    public_csv = pdf.shared_export(profile="public", fmt="csv")
    public_json = pdf.shared_export(profile="public", fmt="json")
    internal_json = pdf.shared_export(profile="internal", fmt="json")

    # Or write export + report files in one call
    write_contract_export(
        pdf,
        "out/announcement-a.public.json",
        profile="public",
        fmt="json",
        report_path="out/announcement-a.public.json.report.json",
    )
```

`ContractExport.render()` returns the serialized export; `ContractExport.report`
is the processing ledger.

## Command line

```sh
# Two public exports (the two supported formats), report sidecar included
pdfplumber announcement-a.pdf --profile public --format csv \
    --out announcement-a.public.csv --report announcement-a.public.csv.report.json
pdfplumber announcement-a.pdf --profile public --format json \
    --out announcement-a.public.json --report announcement-a.public.json.report.json

# One internal export with metadata + annotations + full diagnostics
pdfplumber announcement-a.pdf --profile internal --format json \
    --out announcement-a.internal.json --report announcement-a.internal.json.report.json
```

Without `--profile`, the CLI keeps the original object-dump behavior
(`to_csv` / `to_json`) unchanged.

## End-to-end acceptance scenario

[`examples/export_contract/`](../examples/export_contract/) contains a
dependency-free synthetic PDF builder and a self-checking acceptance script:

1. Builds `announcement-a.pdf` and `announcement-b.pdf` with identical
   announcement text and layout, differing only in the placeholder
   `Author` metadata and the private page annotations; plus
   `announcement-clean.pdf` with no annotations.
2. Produces the two public exports (CSV + JSON) and the one internal export
   (JSON) for documents A and B, plus reports.
3. Asserts the public CSV/JSON of A and B are byte-identical and contain none
   of the planted author/note strings.
4. Computes the recursive diff of the internal A/B exports and asserts the
   differing leaf paths are exactly
   `metadata.Author` and the four annotation `title`/`contents` leaves.
5. Asserts the clean document's report explicitly records
   `no_annotation_material` and remains queryable.

Run it with the project virtualenv:

```sh
.venv/bin/python examples/export_contract/acceptance_check.py
```

The structured verdict is written to
`examples/export_contract/out/comparison-result.json`.
