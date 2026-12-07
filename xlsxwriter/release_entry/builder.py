"""
Build the shortcut entry sheet for an outgoing review workbook.

Each :class:`Entry` is a single shortcut shown to reviewers. Two entries may
display the same text while pointing at different targets (for example an
approved external resource and an internal-only resource). The optional
:class:`~xlsxwriter.release_entry.link_policy.HyperlinkPolicy` decides, from
the real cell, target and approved purpose, whether a shortcut is written as
a clickable link or as plain text.
"""

from dataclasses import dataclass
from typing import List, Optional

from xlsxwriter.utility import xl_rowcol_to_cell
from xlsxwriter.url import Url
from xlsxwriter.workbook import Workbook
from xlsxwriter.worksheet import Worksheet

from .link_policy import HyperlinkPolicy


@dataclass
class Entry:
    """
    A shortcut entry on the release sheet.

    Args:
        text: The text displayed in the cell. Two entries may share it.
        target: The link target (http/https URL, ``external:``/``file://``
            path, or an ``internal:`` location).
        row: Zero-based row on the entry sheet.
        col: Zero-based column on the entry sheet.
        purpose: Why the link is used; matched against the approved purpose.
        explicit: Use ``write_url()`` when True, otherwise ``write()`` so the
            URL auto-detection path is exercised.

    """

    text: str
    target: str
    row: int
    col: int = 0
    purpose: Optional[str] = None
    explicit: bool = True


def build_entry_sheet(
    workbook: Workbook,
    entries: List[Entry],
    policy: Optional[HyperlinkPolicy] = None,
    name: Optional[str] = None,
) -> Worksheet:
    """
    Write the shortcut entries and apply the optional link check.

    Returns the worksheet so callers can add more content. Unapproved cells
    are written as plain strings and therefore create no ``<hyperlink>``
    node and no external relationship.
    """
    worksheet = workbook.add_worksheet(name)

    for entry in entries:
        cell = xl_rowcol_to_cell(entry.row, entry.col)
        url = Url(entry.target)

        approved = policy is None or policy.is_approved(
            cell, url, entry.purpose
        )

        if not approved:
            # Keep the approved display text but drop the link entirely.
            worksheet.write_string(entry.row, entry.col, entry.text)
            continue

        if entry.explicit:
            worksheet.write_url(
                entry.row, entry.col, entry.target, None, entry.text
            )
        else:
            # Rely on write() auto-detecting the URL-like token. An
            # auto-detected link displays the target string itself.
            worksheet.write(entry.row, entry.col, entry.target)

    return worksheet
