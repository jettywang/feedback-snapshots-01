# Field classification and evidence

For compliance workflows, "which tier is this field?" is only useful if the
answer can be re-checked. `pdfplumber.classification` combines marked-content
tags, table geometry, typography, and page boundaries into a report that
names the evidence behind every tier.

```python
import pdfplumber
from pdfplumber.classification import classify_pdf

with pdfplumber.open("report.pdf") as pdf:
    result = classify_pdf(pdf)

print(result.to_json(indent=2))
```

Each resolved field has a `tier`, a `bbox`, a `scope`, and a list of
`evidence` entries. Every evidence entry names its `source` (`tag`,
`table_caption`, `table_header`, `table_cell`, `typography`,
`cross_page_table`, `cross_page_recurrence`, or `page_boundary`), the
exact coordinates or locator values used, and a short character excerpt.

## Tiers

The default configuration assigns shared fields and detail fields different
tiers:

| Category | Example | Role | Default tier |
| --- | --- | --- | --- |
| `document_title` | report masthead | shared | `public` |
| `section_heading` | H1/H2 section title | shared | `internal` |
| `access_metrics` | table metric cells | detail | `restricted` |

Override the config by passing `field_config=[...]`, with entries containing
`name`, `match`, `role`, `tier`, and `reason`. A shared heading records
`scope.applies_to_pages`, so a title printed on page 2 still points back to
the page it was first resolved on.

## Tagged and untagged PDFs

On a tagged page, `Title`/`H2`/`TH`/`TD` marked content supplies field
identity and scope. On an untagged page, the classifier falls back to
typography for headings and to a bold/labelled, non-numeric first row for
table headers. When a table has no repeated header on its continuation page,
the previous segment's header schema is inherited only if the caption (after
normalising `(continued)`) and column geometry both match; the match is
recorded as `cross_page_table` evidence with `header_source_page`.

## Pending review

Candidates that cannot be tied to a configured category are not assigned a
tier. They appear in `result.unresolved`, with page, bbox, text, and a
reason. This includes label/value lines such as `Prepared by: ...` when no
matching field category is configured.

## Synthetic report

`synthetic_report_pdf_bytes()` builds a deterministic two-page report for
tests and demos. Page 1 is tagged; page 2 repeats the title and continues
the same table with no tag or repeated header. The report also contains
label/value lines that are intentionally left pending.
