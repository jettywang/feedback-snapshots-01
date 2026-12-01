# Repairing Malformed PDFs

Many parsing issues can be traced back to malformed PDFs.

Malformed PDFs can often be [fixed via Ghostscript](https://superuser.com/questions/278562/how-can-i-fix-repair-a-corrupted-pdf-file).

`pdfplumber` lets you automatically run those repairs, in several ways:

- `pdfplumber.open(..., repair=True)` will repair your PDF on the fly (but not save the repaired version to disk).
- `pdfplumber.repair(path_to_pdf)` will return a `BytesIO` object holding the bytes of a repaired version of the original file.
- `pdfplumber.repair(path_to_pdf, outfile="path/to/repaired.pdf")` will write a repaired version of the original file to the indicated `outfile` path.

## Custom parameters

- `gs_path=...`: You can pass a custom path for the Ghostscript executable, helpful in case `pdfplumber` is unable to auto-detect your copy of Ghostscript.

## Explicit repair admission

For forensic workflows, repaired text must never be silently treated as the
original evidence. `pdfplumber` therefore offers an explicit, recorded
admission path alongside the convenience flag above.

Pass any object implementing the repairer protocol (such as
`GhostscriptRepairer`, or your own substitute) as `repairer=...`, plus an
`approve_repair` callback that receives a `RepairRequest` and returns whether
the repair is admitted:

```python
import pdfplumber
from pdfplumber.repair import GhostscriptRepairer

def admit(request):
    print(request.summary())  # the application, shown before any repair runs
    return True

with pdfplumber.open(
    "evidence.pdf",
    repairer=GhostscriptRepairer(),
    approve_repair=admit,
) as pdf:
    print(pdf.source_summary())  # states which copy was actually read
```

Behavior:

- Readable documents are parsed directly; no external repair program is
  invoked and no repair request is created.
- Only if direct parsing fails is a `RepairRequest` built (containing the
  original file's name, SHA-256 digest, size, and failure reason) and passed
  to `approve_repair`. Without an approver, or when it returns `False`,
  nothing is repaired and `RepairDenied` is raised.
- An approved repair runs through a `RecordingRepairer`. Each application and
  its actual `RepairOutcome` (`approved`, `denied`, or `failed`) are kept on
  `pdf.repair_records`, including both the original and repaired digests.
- When a repair fails midway, `RepairError` is raised and the outcome states
  exactly what is still available: the untouched original document, with no
  repaired pages or text. The original digest remains checkable in every case.
- `pdf.source_kind` is `"original"` or `"repaired"`, so results always note
  which copy was read; `pdf.source_digest_value` always identifies the
  original bytes.

To inspect a candidate before deciding whether to continue with it, call
`RecordingRepairer.request_repair(...)` directly and open
`record.repaired_stream` yourself.

