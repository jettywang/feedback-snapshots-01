"""
Link approval policy for externally released workbooks.

Outgoing review workbooks are built with XlsxWriter. Some cells become
hyperlinks automatically (when a URL-like string is passed to ``write()``)
and others are created explicitly through ``write_url()``. External
addresses are stored as package relationships while links inside the
workbook are stored as locations. The policy in this module decides which
of those links may survive in a file that leaves the organisation.

A cell that is not approved still keeps its displayed text; only the
clickable link (and, for external links, the package relationship) is
removed.
"""

from dataclasses import dataclass, field
from typing import Optional, Set, Tuple
from urllib.parse import urlsplit

from xlsxwriter.url import Url, UrlTypes


@dataclass
class HyperlinkPolicy:
    """
    Optional link check applied before a workbook is released.

    External links are kept only when the cell, the target host and the
    approved purpose all line up. Internal (in-workbook) links do not leave
    the package and are always retained, so a workbook reorder cannot break
    an internal jump that was previously reachable.

    Args:
        allowed_external: ``(cell, host, purpose)`` triples that may stay as
            external hyperlinks. The cell is an A1 style reference.
        allow_internal: Whether internal ``location`` links are retained.
        enabled: When False every external link is treated as unapproved.
            This keeps the call sites unchanged for callers that opt out of
            external checking. Internal links are still controlled by
            ``allow_internal``.

    """

    allowed_external: Set[Tuple[str, str, str]] = field(default_factory=set)
    allow_internal: bool = True
    enabled: bool = True

    def __post_init__(self) -> None:
        # Normalise the cell reference and host so the policy is insensitive
        # to casing that carries no meaning ($A$1 vs A1, upper/lower host).
        normalised = set()
        for cell, host, purpose in self.allowed_external:
            ref = cell.replace("$", "").upper()
            normalised.add((ref, host.lower(), purpose))
        self.allowed_external = normalised

    def is_approved(
        self, cell: str, url: Url, purpose: Optional[str] = None
    ) -> bool:
        """Return True if the link in ``cell`` may be released."""
        # Internal jumps never leave the package and are governed only by
        # ``allow_internal``; disabling external checking does not strip them.
        if url._link_type == UrlTypes.INTERNAL:
            return self.allow_internal

        if not self.enabled:
            return False

        if url._link_type not in (UrlTypes.URL, UrlTypes.EXTERNAL):
            return False

        if purpose is None:
            return False

        host = urlsplit(url._original_url).hostname
        if host is None:
            return False

        return (cell.replace("$", "").upper(), host.lower(), purpose) in (
            self.allowed_external
        )
