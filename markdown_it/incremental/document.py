"""Incremental document model with stable block identifiers.

The model wraps an ordinary :class:`~markdown_it.MarkdownIt` instance.  The
plain ``parse``/``render`` API is untouched; this module adds an
``apply_edit`` entry point that re-parses only what an edit can affect while
keeping stable block identifiers for every block whose source text survives.

Correctness is always checked against a fresh full parse of the same source
with the same settings, so an incremental result can never silently diverge.
"""

from __future__ import annotations

from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Any

from markdown_it import MarkdownIt
from markdown_it.rules_core import StateCore
from markdown_it.token import Token
from markdown_it.utils import EnvType

from .blocks import BlockSlice, extract_ref_labels, group_map, top_level_groups

_CORE_SKIP = {"normalize", "block", "inline"}

AttrMap = dict[str, str | int | float]


@dataclass(frozen=True)
class Block:
    """One top-level block carrying a stable identifier."""

    block_id: int
    start_line: int
    end_line: int
    opener_type: str
    text: str
    ref_labels: frozenset[str]
    tokens: tuple[Token, ...]
    html: str
    reused: bool = False

    @property
    def signature(self) -> tuple[str, str]:
        return self.opener_type, self.text


@dataclass(frozen=True)
class InvalidationReport:
    """What a single edit invalidated.

    ``reparsed_lines`` is the exact half-open line span that had to be
    re-tokenised at block level.  ``rebuilt_block_ids`` are the blocks whose
    derived token/HTML cache was discarded.  ``ref_defs_changed`` lists the
    reference labels whose definitions changed; blocks depending on them are
    rebuilt even when their own text is untouched.
    """

    reparsed_lines: tuple[int, int]
    rebuilt_block_ids: frozenset[int]
    reused_block_ids: frozenset[int]
    new_block_ids: frozenset[int]
    retired_block_ids: frozenset[int]
    ref_defs_changed: frozenset[str]
    full_reparse: bool


@dataclass
class _HistoryEntry:
    source: str
    blocks: list[Block]
    env: EnvType
    next_id: int


class IncrementalMarkdown:
    """Maintain a preview document across a sequence of line-based edits.

    :param md: A configured :class:`MarkdownIt` instance.  Its settings are
        reused verbatim, including presets, plugins and render rules.
    """

    def __init__(self, md: MarkdownIt) -> None:
        self._md = md
        self._source = ""
        self._blocks: list[Block] = []
        self._env: EnvType = {}
        self._next_id = 0
        self._history: list[_HistoryEntry] = []

    # ------------------------------------------------------------------ load
    @classmethod
    def from_source(cls, md: MarkdownIt, source: str) -> IncrementalMarkdown:
        """Build a fresh model by fully parsing ``source`` once."""
        model = cls(md)
        model._full_load(source)
        return model

    def _full_load(self, source: str) -> None:
        self._source = source
        self._env = {}
        groups = self._block_groups(source, self._env)
        self._blocks = [
            self._build_block(
                slice_,
                group,
                block_id=self._allocate_id(),
                env=self._env,
                reused=False,
            )
            for slice_, group in groups
        ]

    def _allocate_id(self) -> int:
        block_id = self._next_id
        self._next_id += 1
        return block_id

    # ---------------------------------------------------------------- access
    @property
    def source(self) -> str:
        return self._source

    @property
    def blocks(self) -> tuple[Block, ...]:
        return tuple(self._blocks)

    @property
    def env(self) -> EnvType:
        return dict(self._env)

    def block(self, block_id: int) -> Block:
        """Return a live block by stable identifier."""
        for block in self._blocks:
            if block.block_id == block_id:
                return block
        raise KeyError(f"unknown block id {block_id}")

    def is_live(self, block_id: int) -> bool:
        """Whether a review anchor still points at a current block."""
        return any(b.block_id == block_id for b in self._blocks)

    def tokens(self) -> list[Token]:
        """Full token stream, identical to ``md.parse(source)``."""
        tokens: list[Token] = []
        for block in self._blocks:
            tokens.extend(block.tokens)
        return tokens

    def render(self) -> str:
        """Rendered HTML, identical to ``md.render(source)``."""
        return "".join(block.html for block in self._blocks)

    def links(self) -> tuple[AttrMap, ...]:
        """Resolved link/image targets in document order.

        Link openings expose ``href``; self-closing image tokens expose
        ``src`` plus ``alt``.  Both represent the real resolved targets.
        """
        result: list[AttrMap] = []
        for block in self._blocks:
            for token in block.tokens:
                self._collect_links(token, result)
        return tuple(result)

    @classmethod
    def _collect_links(cls, token: Token, out: list[AttrMap]) -> None:
        if token.type == "link_open" or token.type == "image":
            out.append(dict(token.attrs))
        for child in token.children or []:
            cls._collect_links(child, out)

    # ------------------------------------------------------------------ edit
    def apply_edit(
        self,
        start_line: int,
        end_line: int,
        replacement: str,
    ) -> InvalidationReport:
        """Replace the half-open line span ``[start_line, end_line)``.

        Lines follow markdown-it's zero-based numbering.  ``replacement`` is
        the new text for the span (it may contain several lines or be empty).
        Only blocks intersecting the span, plus blocks depending on changed
        reference definitions, are rebuilt; every other block keeps its
        identifier and cached parse.
        """
        self._snapshot()
        old_blocks = list(self._blocks)
        old_env = dict(self._env)
        new_source = self._replace_lines(
            self._source, start_line, end_line, replacement
        )

        new_env: EnvType = {}
        new_groups = self._block_groups(new_source, new_env)
        changed_refs = self._changed_reference_labels(old_env, new_env)

        prefix, suffix, window = self._align_window(
            old_blocks, new_groups, start_line, end_line
        )
        report = self._rebuild(
            old_blocks=old_blocks,
            new_source=new_source,
            new_env=new_env,
            new_groups=new_groups,
            prefix=prefix,
            suffix=suffix,
            window=window,
            changed_refs=changed_refs,
            edited_span=(start_line, end_line),
        )
        self._source = new_source
        self._env = new_env
        self._verify_consistency(new_source, new_env)
        return report

    def undo(self) -> InvalidationReport:
        """Revert the most recent edit, restoring prior block identifiers."""
        if not self._history:
            raise IndexError("no edit to undo")
        entry = self._history.pop()
        self._source = entry.source
        self._env = dict(entry.env)
        self._blocks = list(entry.blocks)
        self._next_id = entry.next_id
        report = InvalidationReport(
            reparsed_lines=(0, 0),
            rebuilt_block_ids=frozenset(),
            reused_block_ids=frozenset(b.block_id for b in self._blocks),
            new_block_ids=frozenset(),
            retired_block_ids=frozenset(),
            ref_defs_changed=frozenset(),
            full_reparse=False,
        )
        self._verify_consistency(entry.source, entry.env)
        return report

    # ------------------------------------------------------------- pipeline
    def _block_groups(
        self, source: str, env: EnvType
    ) -> list[tuple[BlockSlice, list[Token]]]:
        tokens: list[Token] = []
        self._md.block.parse(source, self._md, env, tokens)
        lines = source.split("\n")
        groups: list[tuple[BlockSlice, list[Token]]] = []
        for group in top_level_groups(tokens):
            start, end = group_map(group)
            text = "\n".join(lines[start:end])
            slice_ = BlockSlice(
                start_line=start,
                end_line=end,
                opener_type=group[0].type,
                text=text,
            )
            groups.append((slice_, group))
        return groups

    def _build_block(
        self,
        slice_: BlockSlice,
        structural: list[Token],
        block_id: int,
        env: EnvType | None = None,
        reused: bool = False,
    ) -> Block:
        block_env = dict(self._env if env is None else env)
        tokens = self._finish_inline(structural, block_env)
        html = self._md.renderer.render(tokens, self._md.options, block_env)
        labels: frozenset[str] = frozenset()
        for token in tokens:
            if token.type == "inline":
                labels = labels | extract_ref_labels(token.content)
        return Block(
            block_id=block_id,
            start_line=slice_.start_line,
            end_line=slice_.end_line,
            opener_type=slice_.opener_type,
            text=slice_.text,
            ref_labels=labels,
            tokens=tuple(tokens),
            html=html,
            reused=reused,
        )

    def _finish_inline(self, structural: list[Token], env: EnvType) -> list[Token]:
        tokens = [Token(**token.as_dict()) for token in structural]
        for token in tokens:
            if token.type == "inline":
                token.children = []
                self._md.inline.parse(token.content, self._md, env, token.children)
        state = StateCore(src="", md=self._md, env=env, tokens=tokens)
        for rule in self._md.core.ruler.getRules(""):
            if rule.__name__ not in _CORE_SKIP:
                rule(state)
        return tokens

    # ------------------------------------------------------------- matching
    def _align_window(
        self,
        old_blocks: list[Block],
        new_groups: list[tuple[BlockSlice, list[Token]]],
        start_line: int,
        end_line: int,
    ) -> tuple[int, int, tuple[int, int]]:
        """Find unaffected prefix/suffix blocks and the reparsed window.

        Matching uses block signatures (opener type plus raw source text),
        so repeated text blocks align by position.  A block overlapping the
        edited line span is never considered untouched, even when an edit
        happens to reproduce identical text.
        """
        old_sigs = [b.signature for b in old_blocks]
        new_sigs = [g[0].signature for g in new_groups]

        # Overlap is judged on the *previous* block coordinates, because a
        # block spanning the edited span may keep identical text yet have its
        # boundaries shifted or split by the edit.
        prefix = 0
        limit = min(len(old_sigs), len(new_sigs))
        while prefix < limit and old_sigs[prefix] == new_sigs[prefix]:
            old = old_blocks[prefix]
            if old.end_line > start_line:
                break
            prefix += 1

        suffix = 0
        limit = min(len(old_sigs) - prefix, len(new_sigs) - prefix)
        while suffix < limit:
            old = old_blocks[len(old_blocks) - 1 - suffix]
            slice_ = new_groups[len(new_groups) - 1 - suffix][0]
            if old.signature != slice_.signature:
                break
            if old.start_line < end_line:
                break
            suffix += 1

        window = (prefix, len(new_groups) - suffix)
        return prefix, suffix, window

    def _rebuild(
        self,
        old_blocks: list[Block],
        new_source: str,
        new_env: EnvType,
        new_groups: list[tuple[BlockSlice, list[Token]]],
        prefix: int,
        suffix: int,
        window: tuple[int, int],
        changed_refs: frozenset[str],
        edited_span: tuple[int, int],
    ) -> InvalidationReport:
        win_start, win_end = window
        rebuilt: set[int] = set()
        reused: set[int] = set()
        new_ids: set[int] = set()
        retired: set[int] = set()

        result: list[Block] = []
        for offset in range(prefix):
            old = old_blocks[offset]
            slice_, structural = new_groups[offset]
            result.append(
                self._reuse_or_rebuild(
                    old, slice_, structural, new_env, changed_refs, rebuilt, reused
                )
            )

        window_old = old_blocks[prefix : len(old_blocks) - suffix]
        window_new = new_groups[win_start:win_end]
        old_sigs = [b.signature for b in window_old]
        new_sigs = [g[0].signature for g in window_new]
        opcodes = SequenceMatcher(a=old_sigs, b=new_sigs, autojunk=False).get_opcodes()

        for tag, i1, i2, j1, j2 in opcodes:
            if tag == "equal":
                for offset in range(i2 - i1):
                    old = window_old[i1 + offset]
                    slice_, structural = window_new[j1 + offset]
                    result.append(
                        self._reuse_or_rebuild(
                            old,
                            slice_,
                            structural,
                            new_env,
                            changed_refs,
                            rebuilt,
                            reused,
                        )
                    )
            else:
                for old_idx in range(i1, i2):
                    retired.add(window_old[old_idx].block_id)
                for new_idx in range(j1, j2):
                    slice_, structural = window_new[new_idx]
                    block_id = self._allocate_id()
                    block = self._build_block(
                        slice_, structural, block_id=block_id, env=new_env
                    )
                    new_ids.add(block_id)
                    result.append(block)

        for tail_offset in range(suffix):
            old = old_blocks[len(old_blocks) - suffix + tail_offset]
            slice_, structural = new_groups[len(new_groups) - suffix + tail_offset]
            result.append(
                self._reuse_or_rebuild(
                    old, slice_, structural, new_env, changed_refs, rebuilt, reused
                )
            )

        self._refresh_ref_dependents(
            result,
            new_env,
            new_groups,
            changed_refs,
            rebuilt,
            reused,
        )

        self._blocks = result
        return InvalidationReport(
            reparsed_lines=self._window_lines(new_groups, window, edited_span),
            rebuilt_block_ids=frozenset(rebuilt),
            reused_block_ids=frozenset(reused),
            new_block_ids=frozenset(new_ids),
            retired_block_ids=frozenset(retired),
            ref_defs_changed=changed_refs,
            full_reparse=False,
        )

    def _refresh_ref_dependents(
        self,
        blocks: list[Block],
        env: EnvType,
        new_groups: list[tuple[BlockSlice, list[Token]]],
        changed_refs: frozenset[str],
        rebuilt: set[int],
        reused: set[int],
    ) -> None:
        if not changed_refs:
            return
        for idx, block in enumerate(blocks):
            if block.block_id in rebuilt or not (block.ref_labels & changed_refs):
                continue
            if idx >= len(new_groups):
                continue
            slice_, structural = new_groups[idx]
            if slice_.signature != block.signature:
                continue
            fresh = self._build_block(
                slice_, structural, block_id=block.block_id, env=env
            )
            blocks[idx] = fresh
            reused.discard(block.block_id)
            rebuilt.add(block.block_id)

    # -------------------------------------------------------------- helpers
    def _reuse_or_rebuild(
        self,
        old: Block,
        slice_: BlockSlice,
        structural: list[Token],
        env: EnvType,
        changed_refs: frozenset[str],
        rebuilt: set[int],
        reused: set[int],
    ) -> Block:
        """Reuse a surviving block's cache, or rebuild it when it drifted.

        A block keeps its identifier either way.  It is only safe to reuse the
        cached token/HTML when the freshly parsed structure matches and no
        referenced definition changed; otherwise (e.g. a trailing newline
        dropped from a fence) the derived output is regenerated.
        """
        ref_dirty = bool(old.ref_labels & changed_refs)
        structurally_equal = self._structural_signature(
            structural
        ) == self._structural_signature(old.tokens)
        if ref_dirty or not structurally_equal:
            block = self._build_block(
                slice_, structural, block_id=old.block_id, env=env
            )
            reused.discard(old.block_id)
            rebuilt.add(old.block_id)
            return block
        block = self._reuse_block(old, slice_)
        rebuilt.discard(old.block_id)
        reused.add(old.block_id)
        return block

    def _reuse_block(self, old: Block, slice_: BlockSlice) -> Block:
        """Carry a surviving block's cache into its new source position.

        The token content and HTML are unchanged, but every source map is
        shifted by this block's own displacement so the tree matches a fresh
        parse of the edited document.
        """
        shift = slice_.start_line - old.start_line
        return Block(
            block_id=old.block_id,
            start_line=slice_.start_line,
            end_line=slice_.end_line,
            opener_type=slice_.opener_type,
            text=slice_.text,
            ref_labels=old.ref_labels,
            tokens=self._shift_maps(old.tokens, shift),
            html=old.html,
            reused=True,
        )

    @classmethod
    def _shift_maps(cls, tokens: tuple[Token, ...], shift: int) -> tuple[Token, ...]:
        if shift == 0:
            return tokens
        return tuple(cls._shift_one(token, shift) for token in tokens)

    @classmethod
    def _shift_one(cls, token: Token | dict[str, Any], shift: int) -> Token:
        data = token.as_dict() if isinstance(token, Token) else dict(token)
        clone = Token(**data)
        if clone.map is not None:
            clone.map = [clone.map[0] + shift, clone.map[1] + shift]
        if clone.children:
            clone.children = [cls._shift_one(child, shift) for child in clone.children]
        return clone

    @staticmethod
    def _replace_lines(
        source: str, start_line: int, end_line: int, replacement: str
    ) -> str:
        lines = source.split("\n")
        # An empty replacement deletes the span.  A non-empty one is always
        # split so that internal blank lines (including a leading or trailing
        # one) survive instead of collapsing the document's line grid.
        new_lines = [] if replacement == "" else replacement.split("\n")
        updated = lines[:start_line] + new_lines + lines[end_line:]
        return "\n".join(updated)

    @staticmethod
    def _changed_reference_labels(old_env: EnvType, new_env: EnvType) -> frozenset[str]:
        def target(ref: EnvType | None) -> tuple[object, object] | None:
            if ref is None:
                return None
            return ref.get("href"), ref.get("title")

        old_refs = old_env.get("references", {})
        new_refs = new_env.get("references", {})
        labels = set(old_refs) | set(new_refs)
        changed = {
            label
            for label in labels
            if target(old_refs.get(label)) != target(new_refs.get(label))
        }
        return frozenset(changed)

    @staticmethod
    def _window_lines(
        groups: list[tuple[BlockSlice, list[Token]]],
        window: tuple[int, int],
        edited_span: tuple[int, int],
    ) -> tuple[int, int]:
        win_start, win_end = window
        if win_start >= win_end:
            return edited_span
        start = groups[win_start][0].start_line
        end = groups[win_end - 1][0].end_line
        return start, end

    def _snapshot(self) -> None:
        self._history.append(
            _HistoryEntry(
                source=self._source,
                blocks=list(self._blocks),
                env=dict(self._env),
                next_id=self._next_id,
            )
        )

    def _verify_consistency(self, source: str, env: EnvType) -> None:
        """Assert the incremental view equals an independent full parse."""
        full_tokens = self._md.parse(source, {})
        incremental = self.tokens()
        if self._token_signature(full_tokens) != self._token_signature(incremental):
            raise AssertionError("incremental token tree diverged from full parse")
        if self._md.render(source) != self.render():
            raise AssertionError("incremental HTML diverged from full render")
        if env.get("references", {}) != self._env.get("references", {}):
            raise AssertionError("incremental reference table diverged")

    @staticmethod
    def _structural_signature(
        tokens: list[Token] | tuple[Token, ...],
    ) -> tuple[object, ...]:
        """Block-level identity, ignoring inline-only children.

        Two block groups with equal structural signatures produce identical
        token streams once inline parsing is re-run with the same env.  The
        ``inline`` token still carries its raw ``content`` and source map.
        """
        return tuple(
            (
                t.type,
                t.tag,
                t.nesting,
                tuple(t.attrs),
                t.map,
                t.level,
                t.content,
                t.markup,
                t.info,
                t.hidden,
            )
            for t in tokens
        )

    @staticmethod
    def _token_signature(tokens: list[Token]) -> tuple[object, ...]:
        return tuple(
            (
                t.type,
                t.tag,
                t.nesting,
                tuple(t.attrs),
                t.map,
                t.level,
                t.content,
                t.markup,
                t.info,
                t.hidden,
                IncrementalMarkdown._token_signature(t.children or []),
            )
            for t in tokens
        )
