"""Generative compatibility regressions for tree and streaming XML ingestion."""
from .compare import (
    MISSING_FIELD,
    MISSING_RECORD,
    MISATTRIBUTION,
    UNEXPECTED_RECORD,
    VALUE_MISMATCH,
    compare_index,
    format_mismatches,
)
from .ingest import parse_stream, parse_tree
from .model import (
    ALPHA_CODE,
    ALPHA_NOTE,
    BETA_CODE,
    BETA_NOTE,
    BODY_TAG,
    ID_TAG,
    IndexRecord,
    RecordModel,
    expected_index,
    generate_corpus,
)
from .render import DEFAULT_NS, PREFIXED, RENDER_STYLES, random_layout, render_document

__all__ = [
    "ALPHA_CODE",
    "ALPHA_NOTE",
    "BETA_CODE",
    "BETA_NOTE",
    "BODY_TAG",
    "DEFAULT_NS",
    "ID_TAG",
    "MISSING_FIELD",
    "MISSING_RECORD",
    "MISATTRIBUTION",
    "PREFIXED",
    "RENDER_STYLES",
    "IndexRecord",
    "RecordModel",
    "UNEXPECTED_RECORD",
    "VALUE_MISMATCH",
    "compare_index",
    "expected_index",
    "format_mismatches",
    "generate_corpus",
    "parse_stream",
    "parse_tree",
    "random_layout",
    "render_document",
]
