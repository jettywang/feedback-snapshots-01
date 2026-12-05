"""Optional reference-provenance recording and the lookback tool.

The editing console cuts several annotations out of one Markdown document and
the publishing page recombines the cuts in business order.  Two reference links
with identical visible text may bind to different definitions, and the
definition that was effective at parse time may live outside every cut region.

This module adds an opt-in provenance ledger that stitches together the three
stages where reference knowledge is created in ``markdown-it-py``:

1. the block reference rule collects definitions into ``env["references"]``
   (and losing duplicates into ``env["duplicate_refs"]``) together with source
   line maps;
2. the inline link rule reduces a citation to a ``link_open`` token carrying
   the target that was actually used at parse time;
3. tokens are saved as dictionaries / rebuilt through
   :class:`~markdown_it.tree.SyntaxTreeNode`, so identity must survive
   serialization and reordering.

Every citation occurrence in the *original* document gets a stable id and an
immutable :class:`Occurrence` record containing its independent source
position, the link's actual target and the :class:`DefinitionSource` that was
effective when the original parse ran.  :class:`ProvenancePackage` bundles the
ledger with cut selections and token pieces; :class:`ProvenanceLookback`
reconciles a rearranged / restored publish view against the ledger by stable
ids and original source regions -- never by the current display index.

The recording is fully optional.  Drive a parse with
:meth:`ReferenceProvenance.record` (which installs an event sink in ``env``);
a normal ``MarkdownIt.parse`` call behaves exactly as before and no extra data
is written to tokens or the environment.

The three reference-evidence states the tool keeps distinct are:

- ``definition_filtered``: a reference link was resolved in the original full
  document and its target is recorded, but the effective definition's source
  region is not part of any cut selection;
- ``text_only``: the recombined view only preserves the citation as literal
  text (the link token / anchor is absent in that channel), while the ledger
  still binds it to the original occurrence and its definition;
- ``unresolved``: the citation had no matching definition at the original
  parse time, so the parser never produced a link.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import re
from typing import TYPE_CHECKING, Any, Literal

from .token import Token
from .utils import EnvType

if TYPE_CHECKING:
    from collections.abc import Generator, Sequence

    from .main import MarkdownIt

PACKAGE_FORMAT = "markdown-it-provenance-package/1"
LEDGER_FORMAT = "markdown-it-provenance-ledger/1"

#: Status of a citation occurrence as established by the original parse.
ORIGINAL_RESOLVED = "resolved"
ORIGINAL_INLINE = "inline"
ORIGINAL_UNRESOLVED = "unresolved"

#: Status assigned to a citation inside a cut / recombined package.
PACKAGE_RESOLVED = "resolved"
PACKAGE_INLINE = "inline"
PACKAGE_DEFINITION_FILTERED = "definition_filtered"
PACKAGE_TEXT_ONLY = "text_only"
PACKAGE_UNRESOLVED = "unresolved"


class CitationStatus(str, Enum):
    """Lifecycle status of a citation record."""

    INLINE = "inline"
    RESOLVED = "resolved"
    DEFINITION_FILTERED = "definition_filtered"
    TEXT_ONLY = "text_only"
    UNRESOLVED = "unresolved"


class DefinitionKind(str, Enum):
    """Where a link target is authored."""

    REFERENCE = "reference"
    INLINE_DESTINATION = "inline_destination"


@dataclass(frozen=True)
class Position:
    """Half-open character span plus 1-based line/column coordinates.

    Offsets are absolute character offsets into the original source string.
    Line numbers and columns are 1-based, matching editor conventions.
    """

    start: int
    end: int
    line: int
    end_line: int
    column: int
    end_column: int

    def to_dict(self) -> dict[str, int]:
        return {
            "start": self.start,
            "end": self.end,
            "line": self.line,
            "end_line": self.end_line,
            "column": self.column,
            "end_column": self.end_column,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Position:
        return cls(
            start=int(data["start"]),
            end=int(data["end"]),
            line=int(data["line"]),
            end_line=int(data["end_line"]),
            column=int(data["column"]),
            end_column=int(data["end_column"]),
        )


class SourceIndex:
    """Line-start offset table and span lookup for one source document."""

    def __init__(self, src: str) -> None:
        self.src = src
        self.line_starts: list[int] = [0]
        for index, char in enumerate(src):
            if char == "\n":
                self.line_starts.append(index + 1)

    def line_start(self, line_index: int) -> int:
        """Return the offset of the first character of 0-based line."""
        if line_index < 0:
            return 0
        if line_index < len(self.line_starts):
            return self.line_starts[line_index]
        return len(self.src)

    def line_of_offset(self, offset: int) -> int:
        """Return the 0-based line index containing ``offset``."""
        return bisect_right(self.line_starts, offset) - 1

    def position(self, start: int, end: int) -> Position:
        """Build a :class:`Position` for an absolute half-open span."""
        start_line = self.line_of_offset(start)
        end_line = self.line_of_offset(max(end - 1, start))
        return Position(
            start=start,
            end=end,
            line=start_line + 1,
            end_line=end_line + 1,
            column=start - self.line_start(start_line) + 1,
            end_column=end - self.line_start(end_line) + 1,
        )

    def locate(
        self, needle: str, ordinal: int = 0, *, region_map: list[int] | None = None
    ) -> tuple[int, int] | None:
        """Locate the ``ordinal``-th occurrence of ``needle`` in the source.

        When ``region_map`` is a parser line map ``[begin_line, end_line)``
        the search is restricted to that line range.  Occurrences are counted
        in source order, which keeps repeated identical citations independent.
        """
        if not needle:
            return None
        region_start = 0
        region_end = len(self.src)
        if region_map is not None and len(region_map) == 2:
            region_start = self.line_start(int(region_map[0]))
            region_end = self.line_start(int(region_map[1]))
        search_from = region_start
        found: tuple[int, int] | None = None
        for _ in range(ordinal + 1):
            hit = self.src.find(needle, search_from, region_end)
            if hit < 0:
                return None
            found = (hit, hit + len(needle))
            search_from = hit + 1
        return found


@dataclass
class DefinitionSource:
    """The definition that supplied a link target at parse time."""

    id: str
    label: str
    """Normalized reference label key (e.g. ``"HANDBOOK-A"``)."""

    raw_label: str
    """Label text as written in the source (before normalization)."""

    href: str
    """Actual normalized target the parser resolved to."""

    title: str = ""
    position: Position | None = None
    """Span of the whole definition statement in the original document."""

    label_position: Position | None = None
    """Span of the ``[label]`` bracket group in the original document."""

    map: list[int] = field(default_factory=list)
    """Parser source line map ``[begin_line, end_line_exclusive]`` (0-based)."""

    effective: bool = True
    """True for the definition markdown-it bound the label to (first wins)."""

    kind: DefinitionKind = DefinitionKind.REFERENCE

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "raw_label": self.raw_label,
            "href": self.href,
            "title": self.title,
            "position": self.position.to_dict() if self.position else None,
            "label_position": (
                self.label_position.to_dict() if self.label_position else None
            ),
            "map": list(self.map),
            "effective": self.effective,
            "kind": self.kind.value,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DefinitionSource:
        return cls(
            id=str(data["id"]),
            label=str(data["label"]),
            raw_label=str(data.get("raw_label", "")),
            href=str(data["href"]),
            title=str(data.get("title", "")),
            position=(
                Position.from_dict(data["position"])
                if data.get("position") is not None
                else None
            ),
            label_position=(
                Position.from_dict(data["label_position"])
                if data.get("label_position") is not None
                else None
            ),
            map=[int(x) for x in data.get("map", [])],
            effective=bool(data.get("effective", True)),
            kind=DefinitionKind(data.get("kind", DefinitionKind.REFERENCE.value)),
        )


@dataclass
class Occurrence:
    """One citation occurrence in the original document."""

    id: str
    """Stable ledger id (``occ-0001`` ...), assigned in original source order."""

    ordinal: int
    """1-based ordinal of this occurrence among all citations in the source."""

    kind: Literal["reference", "inline", "reference_text"]
    status: CitationStatus
    text: str
    """Visible link text (the content of the link label)."""

    raw: str
    """Exact source substring of the whole citation syntax."""

    position: Position
    block_map: list[int] | None
    """Source line map of the block token containing the occurrence."""

    block_index: int | None
    """Index of the containing ``inline`` token in the top-level token stream."""

    href: str | None = None
    """Actual target rendered for this occurrence (``None`` when no link formed)."""

    title: str = ""
    label: str | None = None
    """Normalized reference label key, for reference citations."""

    raw_label: str | None = None
    ref_form: str | None = None
    """``full`` / ``collapsed`` / ``shortcut`` / ``inline``."""

    evidence: Literal["token", "text"] = "token"
    """Whether the occurrence is backed by a link token or only source text."""

    definition_id: str | None = None
    """Id of the :class:`DefinitionSource` effective at parse time."""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ordinal": self.ordinal,
            "kind": self.kind,
            "status": self.status.value,
            "text": self.text,
            "raw": self.raw,
            "position": self.position.to_dict(),
            "block_map": list(self.block_map) if self.block_map else None,
            "block_index": self.block_index,
            "href": self.href,
            "title": self.title,
            "label": self.label,
            "raw_label": self.raw_label,
            "ref_form": self.ref_form,
            "evidence": self.evidence,
            "definition_id": self.definition_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Occurrence:
        kind = data["kind"]
        evidence = data.get("evidence", "token")
        return cls(
            id=str(data["id"]),
            ordinal=int(data["ordinal"]),
            kind=kind,
            status=CitationStatus(data["status"]),
            text=str(data.get("text", "")),
            raw=str(data.get("raw", "")),
            position=Position.from_dict(data["position"]),
            block_map=(
                [int(x) for x in data["block_map"]]
                if data.get("block_map") is not None
                else None
            ),
            block_index=(
                int(data["block_index"])
                if data.get("block_index") is not None
                else None
            ),
            href=data.get("href"),
            title=str(data.get("title", "")),
            label=data.get("label"),
            raw_label=data.get("raw_label"),
            ref_form=data.get("ref_form"),
            evidence=evidence,
            definition_id=data.get("definition_id"),
        )

    def definition(self, ledger: ProvenanceLedger) -> DefinitionSource | None:
        """Resolve the effective definition through the owning ledger."""
        if self.definition_id is None:
            return None
        return ledger.get_definition(self.definition_id)


class ProvenanceLedger:
    """Immutable-ish collection of occurrences and definitions for one source."""

    def __init__(
        self,
        occurrences: Sequence[Occurrence] = (),
        definitions: Sequence[DefinitionSource] = (),
        *,
        source_sha256: str = "",
        source_line_count: int = 0,
        format: str = LEDGER_FORMAT,
    ) -> None:
        self.format = format
        self.source_sha256 = source_sha256
        self.source_line_count = source_line_count
        self.occurrences: list[Occurrence] = list(occurrences)
        self.definitions: list[DefinitionSource] = list(definitions)
        self._occ_by_id: dict[str, Occurrence] = {
            occ.id: occ for occ in self.occurrences
        }
        self._def_by_id: dict[str, DefinitionSource] = {
            d.id: d for d in self.definitions
        }

    def get(self, occurrence_id: str) -> Occurrence | None:
        """Return the occurrence with the given stable id."""
        return self._occ_by_id.get(occurrence_id)

    def get_definition(self, definition_id: str) -> DefinitionSource | None:
        return self._def_by_id.get(definition_id)

    def effective_definition(self, normalized_label: str) -> DefinitionSource | None:
        """Return the definition that won label resolution (first definition)."""
        for definition in self.definitions:
            if definition.label == normalized_label and definition.effective:
                return definition
        return None

    def by_status(self, status: CitationStatus | str) -> list[Occurrence]:
        wanted = status.value if isinstance(status, CitationStatus) else status
        return [occ for occ in self.occurrences if occ.status.value == wanted]

    def by_label(self, normalized_label: str) -> list[Occurrence]:
        return [occ for occ in self.occurrences if occ.label == normalized_label]

    def occurrences_in_line_map(self, line_map: Sequence[int]) -> list[Occurrence]:
        """Return occurrences whose 1-based start line falls in ``line_map``."""
        if len(line_map) != 2:
            return []
        begin, end = int(line_map[0]), int(line_map[1])
        return [occ for occ in self.occurrences if begin <= occ.position.line - 1 < end]

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "source_sha256": self.source_sha256,
            "source_line_count": self.source_line_count,
            "occurrences": [occ.to_dict() for occ in self.occurrences],
            "definitions": [d.to_dict() for d in self.definitions],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProvenanceLedger:
        return cls(
            occurrences=[Occurrence.from_dict(d) for d in data.get("occurrences", [])],
            definitions=[
                DefinitionSource.from_dict(d) for d in data.get("definitions", [])
            ],
            source_sha256=str(data.get("source_sha256", "")),
            source_line_count=int(data.get("source_line_count", 0)),
            format=str(data.get("format", LEDGER_FORMAT)),
        )

    @classmethod
    def from_json(cls, text: str) -> ProvenanceLedger:
        return cls.from_dict(json.loads(text))

    @classmethod
    def from_parse(
        cls,
        md: MarkdownIt,
        src: str,
        tokens: Sequence[Token],
        env: EnvType,
        events: Sequence[dict[str, Any]] | None = None,
    ) -> ProvenanceLedger:
        """Build a ledger from a parse result and optional rule events.

        ``events`` are the raw event list collected by
        :class:`ReferenceProvenance`; when omitted the ledger is reconstructed
        from tokens and ``env`` alone (positions are then line/best-effort).
        """
        index = SourceIndex(src)
        definition_events = [
            event for event in (events or []) if event.get("stage") == "definition"
        ]
        link_events = [
            event for event in (events or []) if event.get("stage") == "link_open"
        ]
        miss_events = [
            event for event in (events or []) if event.get("stage") == "reference_miss"
        ]

        definitions = cls._build_definitions(src, index, definition_events, env)

        built: list[tuple[Occurrence, Token | None]] = []
        raw_counters: dict[str, int] = {}

        def next_raw_ordinal(raw: str) -> int:
            ordinal = raw_counters.get(raw, 0)
            raw_counters[raw] = ordinal + 1
            return ordinal

        for event in link_events:
            raw = str(event["raw"])
            span = index.locate(raw, next_raw_ordinal(raw))
            if span is None:
                span = (
                    int(event.get("src_start", 0)),
                    int(event.get("src_end", 0)),
                )
            start, end = span
            position = index.position(start, end)
            block_index, block_map = cls._block_location(tokens, index, start)
            is_inline = (
                event.get("ref_form") == "inline" or event.get("ref_label") is None
            )
            kind: Literal["reference", "inline"] = (
                "inline" if is_inline else "reference"
            )
            ref_label = event.get("ref_label")
            occurrence = Occurrence(
                id="",
                ordinal=0,
                kind=kind,
                status=(
                    CitationStatus.INLINE if is_inline else CitationStatus.RESOLVED
                ),
                text=str(event.get("text", "")),
                raw=raw,
                position=position,
                block_map=list(block_map) if block_map else None,
                block_index=block_index,
                href=event.get("href") or None,
                title=str(event.get("title", "") or ""),
                label=None if is_inline else ref_label,
                ref_form=str(event.get("ref_form") or ("inline" if is_inline else "")),
                evidence="token",
                definition_id=None,
            )
            built.append(
                (occurrence, event.get("token") if isinstance(event, dict) else None)
            )

        # Unresolved reference citations reported by the inline rule.  Events
        # for bracket groups nested inside a failed full citation (e.g. the
        # ``[ghost]`` label of ``[缺][ghost]``) are dropped by span containment.
        candidate_misses: list[tuple[Occurrence, None]] = []
        for event in miss_events:
            raw = str(event["raw"])
            span = index.locate(raw, next_raw_ordinal(raw))
            if span is None:
                continue
            start, end = span
            position = index.position(start, end)
            block_index, block_map = cls._block_location(tokens, index, start)
            occurrence = Occurrence(
                id="",
                ordinal=0,
                kind="reference_text",
                status=CitationStatus.UNRESOLVED,
                text=str(event.get("text", "")),
                raw=raw,
                position=position,
                block_map=list(block_map) if block_map else None,
                block_index=block_index,
                href=None,
                title="",
                label=event.get("ref_label"),
                ref_form=str(event.get("ref_form", "") or ""),
                evidence="text",
                definition_id=None,
            )
            candidate_misses.append((occurrence, None))

        all_candidates: list[tuple[Occurrence, Token | None]] = [
            *built,
            *candidate_misses,
        ]
        # Drop miss occurrences contained in a larger candidate span.
        kept: list[tuple[Occurrence, Token | None]] = []
        for candidate in all_candidates:
            occ = candidate[0]
            if occ.kind == "reference_text":
                contained = any(
                    other[0] is not occ
                    and other[0].position.start <= occ.position.start
                    and occ.position.end <= other[0].position.end
                    and (
                        other[0].position.start < occ.position.start
                        or occ.position.end < other[0].position.end
                    )
                    for other in all_candidates
                )
                if contained:
                    continue
            kept.append(candidate)

        kept.sort(key=lambda item: item[0].position.start)
        occurrences: list[Occurrence] = []
        for ordinal, (occ, token) in enumerate(kept, start=1):
            occ.id = f"occ-{ordinal:04d}"
            occ.ordinal = ordinal
            occurrences.append(occ)
            if token is not None and isinstance(token, Token):
                token.meta["prov_id"] = occ.id

        # For inline links, synthesize a definition source pointing at the
        # occurrence itself: the destination is authored inline, not in a
        # separate reference definition.
        for occ in occurrences:
            if occ.kind == "inline" and occ.href is not None:
                definition = DefinitionSource(
                    id=f"def-inline-{occ.id}",
                    label="",
                    raw_label="",
                    href=occ.href,
                    title=occ.title,
                    position=occ.position,
                    label_position=occ.position,
                    map=list(occ.block_map or []),
                    effective=True,
                    kind=DefinitionKind.INLINE_DESTINATION,
                )
                definitions.append(definition)
                occ.definition_id = definition.id

        definitions.sort(key=lambda d: d.position.start if d.position else 0)
        ledger = cls(
            occurrences=occurrences,
            definitions=definitions,
            source_sha256=hashlib.sha256(src.encode("utf-8")).hexdigest(),
            source_line_count=len(src.splitlines()),
        )

        # Attach the effective reference definition id now that all
        # definitions (including inline syntheses) have stable ids.
        def_by_label = {d.label: d for d in definitions if d.effective and d.label}
        for occ in occurrences:
            if occ.kind == "reference" and occ.label:
                effective_definition = def_by_label.get(occ.label)
                if effective_definition is not None:
                    occ.definition_id = effective_definition.id
        return ledger

    @staticmethod
    def _build_definitions(
        src: str,
        index: SourceIndex,
        events: Sequence[dict[str, Any]],
        env: EnvType,
    ) -> list[DefinitionSource]:
        definitions: list[DefinitionSource] = []
        if events:
            for event in events:
                line_map = [int(x) for x in event.get("map", [0, 1])]
                start = int(event.get("start_offset", index.line_start(line_map[0])))
                label_end_rel = int(event.get("label_end_rel", 1))
                bracket_end = start + label_end_rel + 1
                end = index.line_start(line_map[1]) if len(line_map) == 2 else len(src)
                definitions.append(
                    DefinitionSource(
                        id=f"def-{str(event.get('norm_label', '')).lower()}-{line_map[0]}",
                        label=str(event.get("norm_label", "")),
                        raw_label=str(event.get("raw_label", "")),
                        href=str(event.get("href", "")),
                        title=str(event.get("title", "") or ""),
                        position=index.position(start, max(end, bracket_end)),
                        label_position=index.position(start, bracket_end),
                        map=line_map,
                        effective=bool(event.get("effective", True)),
                        kind=DefinitionKind.REFERENCE,
                    )
                )
            return definitions

        # Fallback: reconstruct from the parser environment when no events exist.
        references = env.get("references", {}) if isinstance(env, dict) else {}
        for label, ref in references.items():
            line_map = [int(x) for x in ref.get("map", [0, 1])]
            start = index.line_start(line_map[0])
            end = index.line_start(line_map[1]) if len(line_map) == 2 else len(src)
            definitions.append(
                DefinitionSource(
                    id=f"def-{str(label).lower()}-{line_map[0]}",
                    label=str(label),
                    raw_label=str(label),
                    href=str(ref.get("href", "")),
                    title=str(ref.get("title", "") or ""),
                    position=index.position(start, end),
                    map=line_map,
                    effective=True,
                    kind=DefinitionKind.REFERENCE,
                )
            )
        for duplicate in env.get("duplicate_refs", []) or []:
            line_map = [int(x) for x in duplicate.get("map", [0, 1])]
            start = index.line_start(line_map[0])
            end = index.line_start(line_map[1]) if len(line_map) == 2 else len(src)
            definitions.append(
                DefinitionSource(
                    id=f"def-{str(duplicate.get('label', '')).lower()}-{line_map[0]}",
                    label=str(duplicate.get("label", "")),
                    raw_label=str(duplicate.get("label", "")),
                    href=str(duplicate.get("href", "")),
                    title=str(duplicate.get("title", "") or ""),
                    position=index.position(start, end),
                    map=line_map,
                    effective=False,
                    kind=DefinitionKind.REFERENCE,
                )
            )
        return definitions

    @staticmethod
    def _block_location(
        tokens: Sequence[Token], index: SourceIndex, offset: int
    ) -> tuple[int | None, list[int] | None]:
        line = index.line_of_offset(offset)
        for token_index, token in enumerate(tokens):
            if token.type == "inline" and token.map:
                begin, end = int(token.map[0]), int(token.map[1])
                if begin <= line < end:
                    return token_index, [begin, end]
        return None, None


@dataclass
class Selection:
    """A cut region of the original document."""

    id: str
    order: int = 0
    title: str = ""
    line_map: list[int] = field(default_factory=list)
    """Original parser line map ``[begin_line, end_line_exclusive]``."""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "order": self.order,
            "title": self.title,
            "line_map": list(self.line_map),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Selection:
        return cls(
            id=str(data["id"]),
            order=int(data.get("order", 0)),
            title=str(data.get("title", "")),
            line_map=[int(x) for x in data.get("line_map", [])],
        )


@dataclass
class Piece:
    """One exported annotation piece: saved tokens and optional raw text."""

    selection_id: str
    order: int
    tokens: list[Token] = field(default_factory=list)
    text: str | None = None
    """Raw source excerpt, used by the text-only transport channel."""

    def to_dict(self) -> dict[str, Any]:
        return {
            "selection_id": self.selection_id,
            "order": self.order,
            "tokens": [token.as_dict() for token in self.tokens],
            "text": self.text,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Piece:
        return cls(
            selection_id=str(data["selection_id"]),
            order=int(data.get("order", 0)),
            tokens=[Token.from_dict(d) for d in data.get("tokens", [])],
            text=data.get("text"),
        )


@dataclass
class CutEntry:
    """Provenance status of one occurrence inside a cut package."""

    occurrence_id: str
    selection_id: str | None
    original_status: str
    package_status: str
    href: str | None
    definition_id: str | None
    definition_in_selection: bool | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "occurrence_id": self.occurrence_id,
            "selection_id": self.selection_id,
            "original_status": self.original_status,
            "package_status": self.package_status,
            "href": self.href,
            "definition_id": self.definition_id,
            "definition_in_selection": self.definition_in_selection,
        }


class ProvenancePackage:
    """A serializable bundle of ledger, selections and rearranged pieces."""

    def __init__(
        self,
        ledger: ProvenanceLedger,
        selections: Sequence[Selection] = (),
        pieces: Sequence[Piece] = (),
        *,
        format: str = PACKAGE_FORMAT,
    ) -> None:
        self.format = format
        self.ledger = ledger
        self.selections = list(selections)
        self.pieces = list(pieces)

    def selection(self, selection_id: str) -> Selection | None:
        for selection in self.selections:
            if selection.id == selection_id:
                return selection
        return None

    def view_tokens(self) -> list[Token]:
        """Flatten pieces into the publish-page token order (by business order)."""
        ordered = sorted(self.pieces, key=lambda piece: piece.order)
        tokens: list[Token] = []
        for piece in ordered:
            tokens.extend(piece.tokens)
        return tokens

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "ledger": self.ledger.to_dict(),
            "selections": [s.to_dict() for s in self.selections],
            "pieces": [p.to_dict() for p in self.pieces],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProvenancePackage:
        return cls(
            ledger=ProvenanceLedger.from_dict(data["ledger"]),
            selections=[Selection.from_dict(d) for d in data.get("selections", [])],
            pieces=[Piece.from_dict(d) for d in data.get("pieces", [])],
            format=str(data.get("format", PACKAGE_FORMAT)),
        )

    @classmethod
    def from_json(cls, text: str) -> ProvenancePackage:
        return cls.from_dict(json.loads(text))

    def _selection_for_occurrence(self, occ: Occurrence) -> Selection | None:
        # Token channel: a prov id stamped on a restored link token is exact.
        for piece in self.pieces:
            for token in iter_tokens(piece.tokens):
                if token.type == "link_open" and token.meta.get("prov_id") == occ.id:
                    return self.selection(piece.selection_id)
        # Region channel: original source line range of the cut selection.
        zero_line = occ.position.line - 1
        for selection in self.selections:
            line_map = selection.line_map
            if len(line_map) == 2 and int(line_map[0]) <= zero_line < int(line_map[1]):
                return selection
        return None

    def cut_report(self) -> list[CutEntry]:
        """Classify every ledger occurrence for this cut/recombination."""
        entries: list[CutEntry] = []
        selected_ranges = [
            tuple(s.line_map) for s in self.selections if len(s.line_map) == 2
        ]
        for occ in self.ledger.occurrences:
            selection = self._selection_for_occurrence(occ)
            definition = occ.definition(self.ledger)
            definition_in_selection: bool | None = None
            package_status = occ.status.value

            if occ.status == CitationStatus.INLINE:
                package_status = PACKAGE_INLINE
            elif occ.status == CitationStatus.UNRESOLVED:
                package_status = PACKAGE_UNRESOLVED
            elif occ.status == CitationStatus.RESOLVED and definition is not None:
                def_line = (
                    definition.position.line - 1
                    if definition.position
                    else (definition.map[0] if definition.map else -1)
                )
                definition_in_selection = any(
                    int(begin) <= def_line < int(end) for begin, end in selected_ranges
                )
                package_status = (
                    PACKAGE_RESOLVED
                    if definition_in_selection
                    else PACKAGE_DEFINITION_FILTERED
                )

            entries.append(
                CutEntry(
                    occurrence_id=occ.id,
                    selection_id=selection.id if selection else None,
                    original_status=occ.status.value,
                    package_status=package_status,
                    href=occ.href,
                    definition_id=occ.definition_id,
                    definition_in_selection=definition_in_selection,
                )
            )
        return entries

    def report_by_status(self) -> dict[str, list[CutEntry]]:
        report: dict[str, list[CutEntry]] = {}
        for entry in self.cut_report():
            report.setdefault(entry.package_status, []).append(entry)
        return report


@dataclass
class AnchorFinding:
    """A link anchor observed in a restored publish view."""

    token_index: int
    occurrence_id: str | None
    final_href: str
    expected_href: str | None
    href_consistent: bool
    occurrence: Occurrence | None
    definition: DefinitionSource | None
    package_status: str | None

    def to_dict(self) -> dict[str, Any]:
        occurrence_position = (
            self.occurrence.position.to_dict() if self.occurrence is not None else None
        )
        definition_position = (
            self.definition.position.to_dict()
            if self.definition is not None and self.definition.position is not None
            else None
        )
        return {
            "token_index": self.token_index,
            "occurrence_id": self.occurrence_id,
            "final_href": self.final_href,
            "expected_href": self.expected_href,
            "href_consistent": self.href_consistent,
            "package_status": self.package_status,
            "occurrence_position": occurrence_position,
            "definition_position": definition_position,
            "definition_href": (
                self.definition.href if self.definition is not None else None
            ),
        }


@dataclass
class TextFinding:
    """A citation observed only as text in a text-channel view."""

    text: str
    matched_occurrence_id: str | None
    match_basis: str
    view_status: str
    original_status: str | None
    expected_href: str | None
    definition: DefinitionSource | None

    def to_dict(self) -> dict[str, Any]:
        definition_position = (
            self.definition.position.to_dict()
            if self.definition is not None and self.definition.position is not None
            else None
        )
        return {
            "text": self.text,
            "matched_occurrence_id": self.matched_occurrence_id,
            "match_basis": self.match_basis,
            "view_status": self.view_status,
            "original_status": self.original_status,
            "expected_href": self.expected_href,
            "definition_position": definition_position,
        }


@dataclass
class ReconciliationReport:
    anchors: list[AnchorFinding]
    text_findings: list[TextFinding]

    @property
    def all_anchors_consistent(self) -> bool:
        return all(finding.href_consistent for finding in self.anchors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "anchors": [f.to_dict() for f in self.anchors],
            "text_findings": [f.to_dict() for f in self.text_findings],
            "all_anchors_consistent": self.all_anchors_consistent,
        }


_FULL_REFERENCE_RE = re.compile(r"\[((?:\\.|[^\]\\])*)\]\s*\[((?:\\.|[^\]\\])*)\]")


def iter_tokens(tokens: Sequence[Token]) -> Generator[Token, None, None]:
    """Yield every token in a stream, descending into inline ``children``."""
    for token in tokens:
        yield token
        if token.children:
            yield from iter_tokens(token.children)


class ProvenanceLookback:
    """The 回查工具: resolve publish-view links back to original provenance."""

    def __init__(
        self,
        ledger: ProvenanceLedger,
        package: ProvenancePackage | None = None,
    ) -> None:
        self.ledger = ledger
        self.package = package
        self._status_by_occurrence: dict[str, str] = {}
        if package is not None:
            self._status_by_occurrence = {
                entry.occurrence_id: entry.package_status
                for entry in package.cut_report()
            }

    def lookup(self, occurrence_id: str) -> Occurrence | None:
        """Look up an original citation occurrence by its stable id."""
        return self.ledger.get(occurrence_id)

    def reconcile_tokens(self, view_tokens: Sequence[Token]) -> ReconciliationReport:
        """Reconcile a restored token stream against the ledger.

        Every ``link_open`` carrying ``meta['prov_id']`` is joined to its
        original occurrence; the final anchor href is compared with the
        recorded actual target and the effective definition target.
        """
        anchors: list[AnchorFinding] = []
        for token_index, token in enumerate(iter_tokens(view_tokens)):
            if token.type != "link_open":
                continue
            occurrence_id = token.meta.get("prov_id")
            occurrence = (
                self.ledger.get(str(occurrence_id))
                if occurrence_id is not None
                else None
            )
            final_href = str(token.attrs.get("href", ""))
            definition = occurrence.definition(self.ledger) if occurrence else None
            expected_href = occurrence.href if occurrence else None
            href_consistent = (
                occurrence is not None
                and expected_href == final_href
                and (definition is None or definition.href == final_href)
            )
            anchors.append(
                AnchorFinding(
                    token_index=token_index,
                    occurrence_id=str(occurrence_id) if occurrence_id else None,
                    final_href=final_href,
                    expected_href=expected_href,
                    href_consistent=href_consistent,
                    occurrence=occurrence,
                    definition=definition,
                    package_status=(
                        self._status_by_occurrence.get(str(occurrence_id))
                        if occurrence_id is not None
                        else None
                    ),
                )
            )
        return ReconciliationReport(anchors=anchors, text_findings=[])

    def reconcile_text(
        self, text: str, selection: Selection | None = None
    ) -> list[TextFinding]:
        """Reconcile a text-channel view (literal citation syntax).

        Full/collapsed reference citations in ``text`` are matched to ledger
        occurrences belonging to ``selection`` (or the whole ledger) by exact
        source syntax in source order.  A citation whose original parse
        resolved is reported as ``text_only``; one that never had a definition
        is reported as ``unresolved``.
        """
        candidates = (
            self.ledger.occurrences_in_line_map(selection.line_map)
            if selection is not None and len(selection.line_map) == 2
            else list(self.ledger.occurrences)
        )
        reference_candidates = [
            occ
            for occ in candidates
            if occ.kind in ("reference", "reference_text") and occ.raw
        ]
        findings: list[TextFinding] = []
        used: set[str] = set()
        for match in _FULL_REFERENCE_RE.finditer(text):
            cited = match.group(0)
            matched: Occurrence | None = None
            for occ in reference_candidates:
                if occ.id in used:
                    continue
                if occ.raw == cited or cited in occ.raw or occ.raw in cited:
                    matched = occ
                    break
            if matched is None:
                findings.append(
                    TextFinding(
                        text=cited,
                        matched_occurrence_id=None,
                        match_basis="unmatched_text",
                        view_status=PACKAGE_TEXT_ONLY,
                        original_status=None,
                        expected_href=None,
                        definition=None,
                    )
                )
                continue
            used.add(matched.id)
            definition = matched.definition(self.ledger)
            if matched.status == CitationStatus.UNRESOLVED:
                view_status = PACKAGE_UNRESOLVED
            else:
                view_status = PACKAGE_TEXT_ONLY
            findings.append(
                TextFinding(
                    text=cited,
                    matched_occurrence_id=matched.id,
                    match_basis=(
                        "selection_region+raw_syntax"
                        if selection is not None
                        else "raw_syntax"
                    ),
                    view_status=view_status,
                    original_status=matched.status.value,
                    expected_href=matched.href,
                    definition=definition,
                )
            )
        return findings


@dataclass
class CutSpec:
    """Description of one cut selection when building a package."""

    selection_id: str
    order: int
    token_indices: Sequence[int]
    title: str = ""
    line_map: list[int] | None = None
    text: str | None = None


def block_group_indices(tokens: Sequence[Token], inline_index: int) -> list[int]:
    """Return the top-level token indices of the block group around an inline.

    Root paragraphs/headings are ``open`` / ``inline`` / ``close`` triples.
    Nested inline tokens (inside lists etc.) fall back to the inline index.
    """
    if (
        0 <= inline_index < len(tokens)
        and tokens[inline_index].type == "inline"
        and inline_index > 0
        and inline_index + 1 < len(tokens)
        and tokens[inline_index - 1].type.endswith("_open")
        and tokens[inline_index + 1].type
        == tokens[inline_index - 1].type.removesuffix("_open") + "_close"
    ):
        return [inline_index - 1, inline_index, inline_index + 1]
    return [inline_index]


def build_package(
    ledger: ProvenanceLedger,
    tokens: Sequence[Token],
    cuts: Sequence[CutSpec],
) -> ProvenancePackage:
    """Build a :class:`ProvenancePackage` from cut specifications.

    Token indices refer to the original parse token stream.  Pieces keep the
    exact token objects (with ``prov_id`` metadata stamped by the ledger);
    serialization through :class:`ProvenancePackage.to_json` simulates saving
    the edited tokens.
    """
    selections: list[Selection] = []
    pieces: list[Piece] = []
    for cut in cuts:
        indices = sorted(
            {
                index
                for group_index in cut.token_indices
                for index in block_group_indices(tokens, group_index)
            }
        )
        piece_tokens = [tokens[index] for index in indices]
        line_map = list(cut.line_map or [])
        if not line_map:
            maps = [
                list(token.map)
                for token in piece_tokens
                if token.type == "inline" and token.map
            ]
            if maps:
                line_map = [min(m[0] for m in maps), max(m[1] for m in maps)]
        selections.append(
            Selection(
                id=cut.selection_id,
                order=cut.order,
                title=cut.title,
                line_map=line_map,
            )
        )
        pieces.append(
            Piece(
                selection_id=cut.selection_id,
                order=cut.order,
                tokens=piece_tokens,
                text=cut.text,
            )
        )
    return ProvenancePackage(ledger=ledger, selections=selections, pieces=pieces)


class ReferenceProvenance:
    """Opt-in entry point for recording and querying reference provenance.

    Example::

        from markdown_it import MarkdownIt
        from markdown_it.provenance import ReferenceProvenance

        tool = ReferenceProvenance(MarkdownIt("commonmark"))
        tokens, ledger = tool.record(source_markdown)
        package = tool.build_package(ledger, tokens, cuts)
        reopened = ProvenancePackage.from_json(package.to_json())
        report = ProvenanceLookback(reopened.ledger, reopened).reconcile_tokens(
            reopened.view_tokens()
        )
    """

    def __init__(self, md: MarkdownIt | None = None) -> None:
        if md is None:
            from .main import MarkdownIt

            md = MarkdownIt()
        self.md = md

    def record(
        self, src: str, env: EnvType | None = None
    ) -> tuple[list[Token], ProvenanceLedger]:
        """Parse ``src`` with provenance events and return tokens + ledger.

        The parse environment carries a private event sink; callers may pass
        their own ``env`` (e.g. with pre-seeded references) and the sink key
        is added without touching existing data.
        """
        parse_env: EnvType = dict(env) if env is not None else {}
        events: list[dict[str, Any]] = []
        parse_env["reference_provenance_events"] = events
        tokens = self.md.parse(src, parse_env)
        ledger = ProvenanceLedger.from_parse(self.md, src, tokens, parse_env, events)
        return tokens, ledger

    def build_package(
        self,
        ledger: ProvenanceLedger,
        tokens: Sequence[Token],
        cuts: Sequence[CutSpec],
    ) -> ProvenancePackage:
        """Create a cut package from parsed tokens and cut specifications."""
        return build_package(ledger, tokens, cuts)

    @staticmethod
    def lookback(
        ledger: ProvenanceLedger, package: ProvenancePackage | None = None
    ) -> ProvenanceLookback:
        """Create a :class:`ProvenanceLookback` query tool."""
        return ProvenanceLookback(ledger, package)
