"""Forensic page-selection review kit built on pdfplumber.

The kit turns an investigator-submitted page checklist into provenanced
machine records and a human preview.  Identity is modelled at two levels:

* ``page_uid`` -- the physical page object, identified by the original
  document (stable evidence id + content fingerprint) and its real 1-based
  PDF page number.  Repeated citations of the same page and re-runs of the
  same review share this id, so the read objects stay cross-checkable.
* ``record_id`` -- one checklist selection within one review round
  (``review_id`` + stable ``item_id`` + source + page).  This is the
  "this selection" scope the task asks for; duplicate citations get distinct
  record ids while pointing at the same ``page_uid``.

Plain ``pdfplumber.Page.extract_text()`` output is stored verbatim as
``extraction.text`` and is the same string a caller gets from pdfplumber
directly, so ordinary text-extraction compatibility is preserved.
"""

from .checklist import Checklist, Selection, load_checklist
from .ledger import ConfirmationLedger
from .reader import Reader, verify_records
from .runner import RunResult, run_review

__all__ = [
    "Checklist",
    "Selection",
    "load_checklist",
    "ConfirmationLedger",
    "Reader",
    "verify_records",
    "RunResult",
    "run_review",
]

__version__ = "1.0.0"
