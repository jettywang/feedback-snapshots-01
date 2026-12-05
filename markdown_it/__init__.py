"""A Python port of Markdown-It"""

__all__ = (
    "MarkdownIt",
    "DEFAULT_PLACEHOLDER",
    "SourceRange",
    "as_ranges",
    "find_source_range",
    "parse_public",
    "project_tokens",
    "render_public",
)
__version__ = "4.3.0"

from .main import MarkdownIt
from .projection import (
    DEFAULT_PLACEHOLDER,
    SourceRange,
    as_ranges,
    find_source_range,
    parse_public,
    project_tokens,
    render_public,
)
