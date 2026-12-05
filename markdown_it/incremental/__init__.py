"""Incremental preview support built on top of markdown-it-py.

The ordinary :class:`~markdown_it.MarkdownIt` ``parse``/``render`` API is
unchanged.  This package adds :class:`IncrementalMarkdown`, a document model
that applies line-based edits incrementally while keeping stable block
identifiers for review anchors.
"""

from __future__ import annotations

from .blocks import BlockSlice
from .document import Block, IncrementalMarkdown, InvalidationReport

__all__ = [
    "Block",
    "BlockSlice",
    "IncrementalMarkdown",
    "InvalidationReport",
]
