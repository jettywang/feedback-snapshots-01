"""Source-scoped shared export contract.

The ordinary extraction surface (:class:`pdfplumber.PDF`,
:class:`pdfplumber.page.Page` and the legacy ``to_csv``/``to_json``
serializers) stays complete and unchanged. This module defines the *export
boundary* used when a structured extraction is handed to another party.

Fields are grouped by their provenance source:

- ``text``         -- the announcement body text (page content stream),
- ``structure``    -- page identity and geometry (always includes
                      ``page_number``),
- ``metadata``     -- the document-global Info dictionary (e.g. ``Author``),
- ``annotations``  -- page-level annotations / private notes,
- ``diagnostics``  -- the processing ledger with source decisions and
                      page-locatable entries.

Two authorization profiles are provided:

- ``public``   -- external review: only ``text`` + ``structure`` columns are
                  emitted, in the exact column plan of the requested format;
- ``internal`` -- internal retention: ``metadata`` and page-level
                  ``annotations`` are emitted together with the full
                  diagnostics ledger.

Every run also produces a :class:`ProcessingReport` (a plain JSON-able dict).
The report always records an explicit result for every source -- including
``annotations`` when the PDF has no annotation material at all -- so the
processing outcome remains queryable afterwards.
"""

from __future__ import annotations

import csv
import hashlib
import json
import pathlib
from dataclasses import dataclass
from datetime import datetime, timezone
from io import StringIO
from typing import Any, Dict, List, Optional, Sequence, Union

from ._version import __version__
from .utils.pdfinternals import decode_text

CONTRACT_NAME = "pdfplumber.shared_export"
CONTRACT_VERSION = "1.0"

PROFILE_PUBLIC = "public"
PROFILE_INTERNAL = "internal"
PROFILES: tuple[str, ...] = (PROFILE_PUBLIC, PROFILE_INTERNAL)

FORMAT_CSV = "csv"
FORMAT_JSON = "json"
FORMATS: tuple[str, ...] = (FORMAT_CSV, FORMAT_JSON)

SOURCE_TEXT = "text"
SOURCE_STRUCTURE = "structure"
SOURCE_METADATA = "metadata"
SOURCE_ANNOTATIONS = "annotations"
SOURCE_DIAGNOSTICS = "diagnostics"

#: Page structure fields retained in every profile/format. ``page_number`` is
#: the non-negotiable locator and is always the first column/field.
PAGE_STRUCTURE_FIELDS: List[str] = [
    "page_number",
    "width",
    "height",
    "rotation",
]

#: Public page record: announcement text plus page structure only.
PUBLIC_PAGE_FIELDS: List[str] = PAGE_STRUCTURE_FIELDS + ["text"]
PUBLIC_CSV_COLUMNS: List[str] = list(PUBLIC_PAGE_FIELDS)

#: Flat long-format columns for the internal CSV export. The same boundary
#: covers document-global metadata rows, page rows and page-level annotation
#: rows; ``page_number`` is carried on every page/annotation row.
INTERNAL_CSV_COLUMNS: List[str] = [
    "record_type",
    "page_number",
    "width",
    "height",
    "rotation",
    "text",
    "annot_index",
    "annot_subtype",
    "annot_title",
    "annot_contents",
    "annot_uri",
    "metadata_key",
    "metadata_value",
]

INTERNAL_JSON_SECTIONS: List[str] = [
    "contract",
    "profile",
    "format",
    "columns",
    "metadata",
    "pages",
    "diagnostics",
]
PUBLIC_JSON_SECTIONS: List[str] = [
    "contract",
    "profile",
    "format",
    "columns",
    "pages",
    "diagnostics",
]


def _validate_profile(profile: str) -> None:
    if profile not in PROFILES:
        raise ValueError(
            f"Unknown export profile {profile!r}; expected one of {PROFILES}."
        )


def _validate_format(fmt: str) -> None:
    if fmt not in FORMATS:
        raise ValueError(f"Unknown export format {fmt!r}; expected one of {FORMATS}.")


def column_plan(profile: str, fmt: str) -> List[str]:
    """Return the exact ordered columns/fields emitted for a profile/format.

    For CSV this is the literal header row. For JSON it is the ordered field
    list of each page record (the top-level sections are reported separately).
    """
    _validate_profile(profile)
    _validate_format(fmt)
    if profile == PROFILE_PUBLIC:
        return list(PUBLIC_CSV_COLUMNS if fmt == FORMAT_CSV else PUBLIC_PAGE_FIELDS)
    if fmt == FORMAT_CSV:
        return list(INTERNAL_CSV_COLUMNS)
    return list(PUBLIC_PAGE_FIELDS + ["annotations"])


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return str(value)


def _annotation_subtype(annot: Dict[str, Any]) -> Optional[str]:
    raw = annot.get("data")
    if not isinstance(raw, dict):
        return None
    subtype = raw.get("Subtype")
    if subtype is None:
        return None
    name = getattr(subtype, "name", subtype)
    if isinstance(name, (bytes, str)):
        decoded = decode_text(name)
    else:
        decoded = str(name)
    decoded = decoded.lstrip("/").strip()
    return decoded or None


def sanitize_annotation(annot: Dict[str, Any], index: int) -> Dict[str, Any]:
    """Project a ``Page.annots`` item onto the serializable contract shape.

    The raw ``data`` dictionary (which may hold indirect PDF objects and a
    back-reference to the :class:`Page`) is deliberately not exported.
    """
    clean: Dict[str, Any] = {
        "page_number": annot.get("page_number"),
        "annot_index": index,
        "object_type": "annot",
        "subtype": _annotation_subtype(annot),
        "title": annot.get("title"),
        "contents": annot.get("contents"),
        "uri": annot.get("uri"),
    }
    for key in (
        "x0",
        "y0",
        "x1",
        "y1",
        "top",
        "bottom",
        "doctop",
        "width",
        "height",
    ):
        if key in annot:
            clean[key] = annot[key]
    return clean


def collect_sources(pdf: Any) -> Dict[str, Any]:
    """Extract every contract source through the unchanged pdfplumber API."""
    pages: List[Dict[str, Any]] = []
    for page in pdf.pages:
        text = page.extract_text() or ""
        annotations = [
            sanitize_annotation(annot, index) for index, annot in enumerate(page.annots)
        ]
        pages.append(
            {
                "page_number": page.page_number,
                "width": page.width,
                "height": page.height,
                "rotation": page.rotation,
                "text": text,
                "annotations": annotations,
            }
        )

    metadata = _json_safe(dict(pdf.metadata))

    source_path = getattr(pdf, "path", None)
    source_name = pathlib.Path(source_path).name if source_path is not None else None
    source_sha256: Optional[str] = None
    if source_path is not None and pathlib.Path(source_path).is_file():
        source_sha256 = hashlib.sha256(
            pathlib.Path(source_path).read_bytes()
        ).hexdigest()

    return {
        "metadata": metadata,
        "pages": pages,
        "source_name": source_name,
        "source_sha256": source_sha256,
    }


def _diagnostics_summary(report: Dict[str, Any]) -> Dict[str, Any]:
    """Safe diagnostics carried inside a public export payload.

    Contains decisions and counts only -- never metadata values or annotation
    note text -- so the public surface stays on the same boundary.
    """
    sources = report["sources"]
    return {
        "status": report["status"],
        "profile": report["profile"],
        "format": report["format"],
        "columns": report["columns"],
        "sources": {
            SOURCE_TEXT: {
                "decision": sources[SOURCE_TEXT]["decision"],
                "pages": sources[SOURCE_TEXT]["pages"],
                "char_count": sources[SOURCE_TEXT]["char_count"],
            },
            SOURCE_STRUCTURE: {
                "decision": sources[SOURCE_STRUCTURE]["decision"],
                "fields": sources[SOURCE_STRUCTURE]["fields"],
            },
            SOURCE_METADATA: {
                "decision": sources[SOURCE_METADATA]["decision"],
                "field_count": sources[SOURCE_METADATA]["field_count"],
            },
            SOURCE_ANNOTATIONS: {
                "decision": sources[SOURCE_ANNOTATIONS]["decision"],
                "count": sources[SOURCE_ANNOTATIONS]["count"],
                "result": sources[SOURCE_ANNOTATIONS]["result"],
            },
        },
        "withheld_field_entries": len(report["withheld_fields"]),
    }


def build_processing_report(
    sources: Dict[str, Any],
    *,
    profile: str,
    fmt: str,
    columns: Sequence[str],
) -> Dict[str, Any]:
    """Build the queryable processing ledger for one export run."""
    _validate_profile(profile)
    _validate_format(fmt)
    public = profile == PROFILE_PUBLIC
    pages = sources["pages"]
    metadata = sources["metadata"]

    all_annotations = [annot for page in pages for annot in page["annotations"]]

    metadata_fields = [
        {
            "key": key,
            "source": SOURCE_METADATA,
            "decision": "withheld" if public else "included",
        }
        for key in metadata
    ]

    annotation_pages: List[Dict[str, Any]] = []
    withheld_fields: List[Dict[str, Any]] = []
    for page in pages:
        items: List[Dict[str, Any]] = []
        for annot in page["annotations"]:
            locator = {
                "page_number": page["page_number"],
                "annot_index": annot["annot_index"],
                "subtype": annot.get("subtype"),
            }
            items.append(
                {
                    **locator,
                    "has_title": bool(annot.get("title")),
                    "has_contents": bool(annot.get("contents")),
                    "has_uri": bool(annot.get("uri")),
                    "decision": "withheld" if public else "included",
                }
            )
            if public:
                for field in ("title", "contents", "uri"):
                    if annot.get(field):
                        withheld_fields.append(
                            {
                                "source": SOURCE_ANNOTATIONS,
                                "field": field,
                                "page_number": page["page_number"],
                                "annot_index": annot["annot_index"],
                                "subtype": annot.get("subtype"),
                                "reason": (
                                    f"profile={PROFILE_PUBLIC} excludes "
                                    "page-level annotation fields"
                                ),
                            }
                        )
        annotation_pages.append(
            {
                "page_number": page["page_number"],
                "count": len(page["annotations"]),
                "items": items,
            }
        )

    if public:
        for key in metadata:
            withheld_fields.append(
                {
                    "source": SOURCE_METADATA,
                    "field": key,
                    "reason": (
                        f"profile={PROFILE_PUBLIC} excludes the document-global "
                        "metadata dictionary"
                    ),
                }
            )

    annotation_result = "present" if all_annotations else "no_annotation_material"
    empty_sources: List[str] = []
    if not all_annotations:
        empty_sources.append(SOURCE_ANNOTATIONS)

    return {
        "contract": CONTRACT_NAME,
        "contract_version": CONTRACT_VERSION,
        "tool": "pdfplumber",
        "tool_version": __version__,
        "status": "completed",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": profile,
        "format": fmt,
        "columns": list(columns),
        "authorization": {
            "granted_profile": profile,
            "allowed_sources": (
                [SOURCE_TEXT, SOURCE_STRUCTURE]
                if public
                else [
                    SOURCE_TEXT,
                    SOURCE_STRUCTURE,
                    SOURCE_METADATA,
                    SOURCE_ANNOTATIONS,
                    SOURCE_DIAGNOSTICS,
                ]
            ),
            "restricted_sources": (
                []
                if not public
                else [
                    SOURCE_METADATA,
                    SOURCE_ANNOTATIONS,
                ]
            ),
        },
        "source_document": {
            "name": sources["source_name"],
            "sha256": sources["source_sha256"],
            "page_count": len(pages),
        },
        "sources": {
            SOURCE_TEXT: {
                "decision": "included",
                "pages": len(pages),
                "char_count": sum(len(page["text"]) for page in pages),
            },
            SOURCE_STRUCTURE: {
                "decision": "included",
                "fields": list(PAGE_STRUCTURE_FIELDS),
            },
            SOURCE_METADATA: {
                "scope": "document_global",
                "decision": "included" if not public else "withheld",
                "field_count": len(metadata),
                "fields": metadata_fields,
            },
            SOURCE_ANNOTATIONS: {
                "scope": "page_level",
                "decision": "included" if not public else "withheld",
                "present": bool(all_annotations),
                "count": len(all_annotations),
                "result": annotation_result,
                "pages": annotation_pages,
            },
            SOURCE_DIAGNOSTICS: {
                "decision": "included",
                "detail": "full_ledger" if not public else "locator_summary",
            },
        },
        "withheld_fields": withheld_fields,
        "empty_sources": empty_sources,
    }


def _public_page_record(page: Dict[str, Any]) -> Dict[str, Any]:
    return {field: page[field] for field in PUBLIC_PAGE_FIELDS}


def build_json_document(
    sources: Dict[str, Any], report: Dict[str, Any]
) -> Dict[str, Any]:
    profile = report["profile"]
    if profile == PROFILE_PUBLIC:
        return {
            "contract": {
                "name": CONTRACT_NAME,
                "version": CONTRACT_VERSION,
            },
            "profile": PROFILE_PUBLIC,
            "format": FORMAT_JSON,
            "columns": list(PUBLIC_PAGE_FIELDS),
            "pages": [_public_page_record(page) for page in sources["pages"]],
            "diagnostics": _diagnostics_summary(report),
        }
    return {
        "contract": {
            "name": CONTRACT_NAME,
            "version": CONTRACT_VERSION,
        },
        "profile": PROFILE_INTERNAL,
        "format": FORMAT_JSON,
        "columns": [
            "metadata",
            "pages[].page_number",
            "pages[].width",
            "pages[].height",
            "pages[].rotation",
            "pages[].text",
            "pages[].annotations[]",
            "diagnostics",
        ],
        "metadata": sources["metadata"],
        "pages": [
            {
                **_public_page_record(page),
                "annotations": page["annotations"],
            }
            for page in sources["pages"]
        ],
        "diagnostics": report,
    }


def build_internal_csv_rows(sources: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for page in sources["pages"]:
        rows.append(
            {
                "record_type": "page",
                "page_number": page["page_number"],
                "width": page["width"],
                "height": page["height"],
                "rotation": page["rotation"],
                "text": page["text"],
            }
        )
        for annot in page["annotations"]:
            rows.append(
                {
                    "record_type": "annot",
                    "page_number": page["page_number"],
                    "annot_index": annot["annot_index"],
                    "annot_subtype": annot.get("subtype"),
                    "annot_title": annot.get("title"),
                    "annot_contents": annot.get("contents"),
                    "annot_uri": annot.get("uri"),
                }
            )
    for key, value in sources["metadata"].items():
        rows.append(
            {
                "record_type": SOURCE_METADATA,
                "metadata_key": key,
                "metadata_value": _json_safe(value),
            }
        )
    return rows


def _csv_cell(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return value


def render_csv(rows: Sequence[Dict[str, Any]], columns: Sequence[str]) -> str:
    buffer = StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=list(columns),
        extrasaction="ignore",
        quoting=csv.QUOTE_MINIMAL,
        escapechar="\\",
        lineterminator="\n",
    )
    writer.writeheader()
    for row in rows:
        writer.writerow({key: _csv_cell(row.get(key)) for key in columns})
    return buffer.getvalue()


@dataclass
class ContractExport:
    """A rendered contract export plus its processing report."""

    profile: str
    fmt: str
    columns: List[str]
    report: Dict[str, Any]
    csv_text: Optional[str] = None
    json_document: Optional[Dict[str, Any]] = None

    def render(self, indent: Optional[int] = 2) -> str:
        if self.fmt == FORMAT_CSV:
            assert self.csv_text is not None
            return self.csv_text
        assert self.json_document is not None
        return json.dumps(
            self.json_document, ensure_ascii=False, indent=indent, default=str
        )

    def write(
        self,
        out_path: Union[str, pathlib.Path],
        report_path: Optional[Union[str, pathlib.Path]] = None,
    ) -> "ContractExport":
        out_path = pathlib.Path(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(self.render(), encoding="utf-8")
        if report_path is None:
            report_path = pathlib.Path(str(out_path) + ".report.json")
        report_path = pathlib.Path(report_path)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(self.report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return self


def shared_export(
    pdf: Any,
    *,
    profile: str = PROFILE_PUBLIC,
    fmt: str = FORMAT_JSON,
) -> ContractExport:
    """Build the source-scoped shared export for an open :class:`PDF`.

    The caller owns the PDF lifecycle (use ``with pdfplumber.open(...)``).
    """
    _validate_profile(profile)
    _validate_format(fmt)
    columns = column_plan(profile, fmt)
    sources = collect_sources(pdf)
    report = build_processing_report(sources, profile=profile, fmt=fmt, columns=columns)
    if fmt == FORMAT_CSV:
        if profile == PROFILE_PUBLIC:
            rows = [_public_page_record(page) for page in sources["pages"]]
        else:
            rows = build_internal_csv_rows(sources)
        csv_text = render_csv(rows, columns)
        return ContractExport(
            profile=profile,
            fmt=FORMAT_CSV,
            columns=columns,
            report=report,
            csv_text=csv_text,
        )
    document = build_json_document(sources, report)
    return ContractExport(
        profile=profile,
        fmt=FORMAT_JSON,
        columns=columns,
        report=report,
        json_document=document,
    )


def write_contract_export(
    pdf: Any,
    out_path: Union[str, pathlib.Path],
    *,
    profile: str = PROFILE_PUBLIC,
    fmt: str = FORMAT_JSON,
    report_path: Optional[Union[str, pathlib.Path]] = None,
) -> ContractExport:
    """Build an export and write both the export file and its report."""
    bundle = shared_export(pdf, profile=profile, fmt=fmt)
    return bundle.write(out_path, report_path=report_path)


def load_processing_report(
    report_path: Union[str, pathlib.Path],
) -> Dict[str, Any]:
    """Load a persisted processing report (the queryable processing result)."""
    report: Dict[str, Any] = json.loads(
        pathlib.Path(report_path).read_text(encoding="utf-8")
    )
    return report
