"""Deliberately weak engines used by the acceptance suite.

These exist so the tests can prove they reject implementations that only
pretend to be incremental.  They are not part of the shipped API.
"""

from __future__ import annotations

from markdown_it.incremental.document import (
    Block,
    IncrementalMarkdown,
    InvalidationReport,
)


class LineOnlyEngine(IncrementalMarkdown):
    """Shifts line coordinates after an edit but keeps the old render cache.

    It mimics an editor that only recomputes line numbers: link targets and
    block boundaries go stale, so the result can no longer match a fresh full
    re-read.
    """

    def apply_edit(
        self, start_line: int, end_line: int, replacement: str
    ) -> InvalidationReport:
        new_source = self._replace_lines(self.source, start_line, end_line, replacement)
        self._snapshot()
        stale = [
            Block(
                block_id=block.block_id,
                start_line=block.start_line,
                end_line=block.end_line,
                opener_type=block.opener_type,
                text=block.text,
                ref_labels=block.ref_labels,
                tokens=block.tokens,
                html=block.html,
                reused=True,
            )
            for block in self.blocks
        ]
        self._source = new_source
        self._blocks = stale
        return InvalidationReport(
            reparsed_lines=(start_line, end_line),
            rebuilt_block_ids=frozenset(),
            reused_block_ids=frozenset(b.block_id for b in stale),
            new_block_ids=frozenset(),
            retired_block_ids=frozenset(),
            ref_defs_changed=frozenset(),
            full_reparse=False,
        )


class FullRebroadcastEngine(IncrementalMarkdown):
    """Re-parses correctly but mints fresh identifiers for every block.

    Output stays correct, but every review anchor is invalidated on each
    edit because no block identity is preserved.
    """

    def apply_edit(
        self, start_line: int, end_line: int, replacement: str
    ) -> InvalidationReport:
        new_source = self._replace_lines(self.source, start_line, end_line, replacement)
        self._snapshot()
        self._blocks = []
        self._next_id += 10_000
        self._full_load(new_source)
        fresh_ids = frozenset(b.block_id for b in self.blocks)
        return InvalidationReport(
            reparsed_lines=(0, new_source.count("\n") + 1),
            rebuilt_block_ids=fresh_ids,
            reused_block_ids=frozenset(),
            new_block_ids=fresh_ids,
            retired_block_ids=frozenset(),
            ref_defs_changed=frozenset(),
            full_reparse=True,
        )


__all__ = ["LineOnlyEngine", "FullRebroadcastEngine", "Block"]
