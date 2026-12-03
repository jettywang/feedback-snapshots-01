from __future__ import annotations

import hashlib
import os
import re
from typing import TYPE_CHECKING, Any

from dissect.cstruct.dump import DUMP_COLORS, _describe_fields, hexdump
from dissect.cstruct.exception import Error
from dissect.cstruct.types.structure import Structure, Union

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

INDEX_SCHEMA = "cstruct-evidence-index/1"
REFERENCE_SCHEMA = "cstruct-evidence-reference/1"
PROJECTION_SCHEMA = "cstruct-evidence-window/1"
EXPORT_SCHEMA = "cstruct-evidence-export/1"

_LOCATOR_PREFIX = "cstruct-evidence/1"
_BRACKET_DIMENSIONS = re.compile(r"(?:\[[^\[\]]*\])+$")
_ELEMENT_INDEX = re.compile(r"^\[\d+\]$")
_HASH_BLOCK = 1 << 20


class EvidenceError(Error):
    """Base class for evidence export errors."""


class UnknownFieldPath(EvidenceError, KeyError):
    """A referenced field path does not exist in the indexed structure."""


class FieldNotApproved(EvidenceError):
    """A field is not on the approved reference allowlist."""


class EvidenceLocationError(EvidenceError):
    """A source location cannot be read back from the bound source material."""


class FieldApproval:
    """Allowlist of field paths that may be exported as approved evidence.

    Paths are dotted cstruct field paths, using ``[i]`` for array elements, e.g.
    ``payload.text`` or ``events[0].name``. Approving a container field also
    approves every field nested below it. Identity is the field path (and thus
    its parsed source range); two fields that contain identical bytes but live
    at different paths are never treated as the same approved field.
    """

    def __init__(self, paths: Iterable[str] = ()) -> None:
        self._paths: set[str] = set()
        for path in paths:
            self.approve(path)

    def approve(self, path: str) -> FieldApproval:
        if not isinstance(path, str) or not path.strip():
            raise ValueError("Approved field paths must be non-empty strings")
        self._paths.add(path.strip())
        return self

    @property
    def paths(self) -> tuple[str, ...]:
        return tuple(sorted(self._paths))

    def allows(self, path: str) -> bool:
        """Return whether ``path`` is approved exactly or through an approved container."""
        for approved in self._paths:
            if path == approved or path.startswith(f"{approved}.") or path.startswith(f"{approved}["):
                return True
        return False

    def __contains__(self, path: object) -> bool:
        return isinstance(path, str) and self.allows(path)

    def __repr__(self) -> str:
        return f"FieldApproval({list(self._paths)!r})"


class _Source:
    """Read-only binding to the original source material (a device file or bytes)."""

    kind: str
    path: str | None
    data: bytes | None
    size: int

    def __init__(self, kind: str, *, path: str | None = None, data: bytes | None = None) -> None:
        self.kind = kind
        self.path = path
        self.data = data
        if kind == "file":
            if path is None:
                raise EvidenceLocationError("File source requires a path")
            self.size = os.path.getsize(path)
        else:
            self.size = len(data or b"")
        self._digest: str | None = None

    @classmethod
    def coerce(cls, source: Any) -> _Source | None:
        if source is None or isinstance(source, _Source):
            return source
        if isinstance(source, (str, os.PathLike)):
            return cls("file", path=os.path.abspath(os.fspath(source)))
        if isinstance(source, (bytes, bytearray, memoryview)):
            return cls("bytes", data=bytes(source))
        raise TypeError(f"Unsupported evidence source: {type(source).__name__}")

    def read_range(self, offset: int, length: int) -> bytes:
        if offset < 0 or length < 0:
            raise EvidenceLocationError(f"Invalid source range: offset={offset}, length={length}")
        if self.kind == "bytes":
            chunk = self.data[offset : offset + length]  # type: ignore[index]
            if len(chunk) != length:
                raise EvidenceLocationError(
                    f"Source bytes do not cover [{offset:#x}, {offset + length:#x}): "
                    f"got {len(chunk)} of {length} bytes"
                )
            return chunk

        try:
            with open(self.path, "rb") as handle:  # noqa: PTH123 - explicit read-only archive access
                handle.seek(offset)
                chunk = handle.read(length)
        except OSError as exc:
            raise EvidenceLocationError(f"Cannot read source file {self.path!r} at {offset:#x}: {exc}") from exc
        if len(chunk) != length:
            raise EvidenceLocationError(
                f"Source file {self.path!r} does not cover [{offset:#x}, {offset + length:#x}): "
                f"got {len(chunk)} of {length} bytes"
            )
        return chunk

    def digest(self) -> str:
        if self._digest is None:
            digest = hashlib.sha256()
            if self.kind == "bytes":
                digest.update(self.data or b"")
            else:
                with open(self.path, "rb") as handle:  # noqa: PTH123
                    for block in iter(lambda: handle.read(_HASH_BLOCK), b""):
                        digest.update(block)
            self._digest = digest.hexdigest()
        return self._digest

    def descriptor(self, base_offset: int) -> dict[str, Any]:
        descriptor: dict[str, Any] = {
            "kind": self.kind,
            "size": self.size,
            "sha256": self.digest(),
            "base_offset": base_offset,
        }
        if self.path is not None:
            descriptor["path"] = self.path
        return descriptor


def _path_segment(display_name: str) -> str:
    """Convert a dump tree node name to its stable field path segment.

    Array dimensions written in the definition (``title[text_len]``, ``matrix[2][3]``)
    are presentation details of the declared type; the reference path uses the field
    name. Element nodes are already just ``[i]``.
    """
    if _ELEMENT_INDEX.fullmatch(display_name):
        return display_name
    return _BRACKET_DIMENSIONS.sub("", display_name)


def _walk_field_tree(nodes: list[dict[str, Any]], prefix: str, records: list[dict[str, Any]]) -> None:
    for node in nodes:
        display_name = node.get("name")
        if display_name is None:
            # Anonymous struct/union member: the dump tree nests its fields, but cstruct
            # promotes them onto the parent, so the path prefix stays unchanged.
            if node.get("fields"):
                _walk_field_tree(node["fields"], prefix, records)
            continue

        segment = _path_segment(display_name)
        if segment.startswith("["):
            path = f"{prefix}{segment}" if prefix else segment
        else:
            path = f"{prefix}.{segment}" if prefix else segment

        record: dict[str, Any] = {
            "path": path,
            "name": segment,
            "declared_name": display_name,
            "type": node.get("type"),
            "kind": node.get("kind") or ("bitfield" if node.get("bits") is not None else "leaf"),
            "relative_offset": node.get("offset"),
            "length": node.get("size"),
            "display": node.get("display"),
        }
        if node.get("bits") is not None:
            record["bits"] = node["bits"]
        records.append(record)

        if node.get("fields"):
            _walk_field_tree(node["fields"], path, records)


def _build_records(obj: Structure, base_offset: int) -> list[dict[str, Any]]:
    """Build stable path records with absolute source coordinates from the real parse tree.

    The ranges come from :func:`dissect.cstruct.dump._describe_fields`, which follows
    ``Structure._read`` exactly (explicit offsets, alignment, shared bit-field storage
    and the sizes recorded while reading dynamic fields). Nothing here counts displayed
    hex characters or line wraps.
    """
    tree = _describe_fields(obj, 0)
    records: list[dict[str, Any]] = []
    _walk_field_tree(tree["fields"] if isinstance(tree, dict) else tree, "", records)

    for record in records:
        relative_offset = record.get("relative_offset")
        length = record.get("length")
        if isinstance(relative_offset, int) and isinstance(length, int):
            record["offset"] = base_offset + relative_offset
            record["end"] = record["offset"] + length
        else:
            record["offset"] = None
            record["end"] = None
        record["approved"] = False
    return records


def _resolve_parsed_value(obj: Structure, path: str) -> Any:
    """Resolve a dotted field path (with ``[i]`` indices) on a parsed structure."""
    current: Any = obj
    for part in path.split("."):
        name = part
        indices: list[int] = []
        while (match := re.search(r"\[(\d+)\]$", name)):
            indices.append(int(match.group(1)))
            name = name[: match.start()]
        current = getattr(current, name)
        for index in reversed(indices):
            current = current[index]
    return current


def compute_placement(
    record: dict[str, Any],
    *,
    width: int,
    window_start: int,
    window_length: int | None = None,
) -> dict[str, Any]:
    """Compute a field's position inside a presentation window.

    The window is a hex projection with ``width`` bytes per row whose first byte is at
    the absolute source offset ``window_start``. The returned coordinates are purely
    geometric: they depend on ``width``/``window_start``/clipping, while the field's
    absolute ``offset``/``length`` come from the parse and never change.
    """
    if not isinstance(width, int) or width < 1:
        raise ValueError(f"Invalid window width: {width!r}")
    start = record.get("offset")
    length = record.get("length")
    if not isinstance(start, int) or not isinstance(length, int):
        raise EvidenceLocationError(f"Field {record.get('path')!r} has no known source range")

    end = start + length
    relative_start = start - window_start
    relative_end = end - window_start  # exclusive

    first_row = relative_start // width
    last_row = (relative_end - 1) // width

    rows: list[dict[str, Any]] = []
    for row in range(first_row, last_row + 1):
        grid_low = row * width
        grid_high = grid_low + width
        segment_low = max(relative_start, grid_low)
        segment_high = min(relative_end, grid_high)
        if window_length is not None:
            segment_low = max(segment_low, 0)
            segment_high = min(segment_high, window_length)
        if segment_high <= segment_low:
            continue
        rows.append(
            {
                "row": row,
                "address": window_start + grid_low,
                "column_start": segment_low - grid_low,
                "column_end": segment_high - grid_low,
                "source_offset": window_start + segment_low,
                "length": segment_high - segment_low,
            }
        )

    return {
        "path": record["path"],
        "width": width,
        "window_start": window_start,
        "window_length": window_length,
        "offset": start,
        "length": length,
        "end": end,
        "window_offset": relative_start,
        "start_row": first_row,
        "start_column": relative_start - first_row * width,
        "end_row": last_row,
        "end_column": relative_end - last_row * width,
        "row_count": len(rows),
        "crosses_line": last_row > first_row,
        "clipped_before_window": relative_start < 0,
        "clipped_after_window": window_length is not None and relative_end > window_length,
        "rows": rows,
    }


def render_window(
    data: bytes | bytearray | memoryview,
    *,
    width: int = 16,
    offset: int = 0,
    highlights: Sequence[tuple[int, int, str]] | None = None,
    color: bool = False,
) -> str:
    """Render a width-configurable plain hex projection of a window.

    Color is optional presentation decoration. When ``color`` is true and absolute
    ``highlights`` ranges ``(start, end, ansi_color)`` are given, the existing
    :func:`dissect.cstruct.dump.hexdump` palette machinery colors those byte ranges.
    The returned text never participates in location: callers must index with the
    coordinates in :func:`compute_placement`.
    """
    payload = bytes(data)
    if not color or not highlights:
        return hexdump(payload, width=width, offset=offset, output="string", pretty=False)

    segments: list[tuple[int, str]] = []
    cursor = 0
    for start, end, ansi_color in sorted(highlights, key=lambda item: item[0]):
        relative_start = max(0, start - offset)
        relative_end = min(len(payload), end - offset)
        if relative_start > cursor:
            segments.append((relative_start - cursor, ""))
        if relative_end > relative_start:
            segments.append((relative_end - relative_start, ansi_color))
        cursor = max(cursor, relative_end)
    if cursor < len(payload):
        segments.append((len(payload) - cursor, ""))

    return hexdump(payload, width=width, offset=offset, output="string", palette=segments)


def backcheck_reference(
    reference: dict[str, Any],
    source: Any = None,
) -> dict[str, Any]:
    """Re-read the source segment named by an evidence reference and compare fingerprints.

    Args:
        reference: A reference dict produced by :meth:`EvidenceIndex.reference` or
            :meth:`EvidenceIndex.export`.
        source: Optional source material to read from (a file path or bytes). When omitted,
            the file path recorded in the reference is used. Bytes-only references need an
            explicit ``source`` because the full source is not embedded in the reference.

    Returns:
        A JSON-serializable result dict with ``ok`` and the compared hashes.
    """
    field = reference.get("field") or {}
    offset = field.get("offset")
    length = field.get("length")
    content = reference.get("content") or {}
    expected_hex = content.get("hex")
    expected_sha = content.get("sha256")
    base_offset = (reference.get("source") or {}).get("base_offset", 0)

    result: dict[str, Any] = {
        "ok": False,
        "path": field.get("path"),
        "offset": offset,
        "length": length,
        "base_offset": base_offset,
        "expected_sha256": expected_sha,
        "actual_sha256": None,
        "bytes_match": False,
        "sha256_match": False,
        "error": None,
    }

    try:
        if source is not None:
            source_obj = _Source.coerce(source)
        else:
            source_descriptor = reference.get("source") or {}
            path = source_descriptor.get("path")
            if source_descriptor.get("kind") == "file" and path:
                source_obj = _Source.coerce(path)
            else:
                raise EvidenceLocationError("Reference has no file path; pass the original source bytes to backcheck")

        if not isinstance(offset, int) or not isinstance(length, int):
            raise EvidenceLocationError("Reference field lacks an absolute offset and length")

        chunk = source_obj.read_range(offset, length)
    except (EvidenceError, OSError, TypeError, ValueError) as exc:
        result["error"] = str(exc)
        return result

    actual_sha = hashlib.sha256(chunk).hexdigest()
    result["actual_sha256"] = actual_sha
    result["bytes_match"] = expected_hex is None or chunk.hex() == expected_hex
    result["sha256_match"] = expected_sha is None or actual_sha == expected_sha
    result["ok"] = result["bytes_match"] and result["sha256_match"]
    result["source"] = source_obj.descriptor(base_offset)
    return result


class EvidenceIndex:
    """Stable address index for a parsed cstruct structure.

    The index separates three concerns that must not be conflated in an evidence
    report:

    - **Source coordinates**: every field's absolute ``offset``/``length`` in the
      bound read-only source, taken from the real parser result.
    - **Approval**: an explicit path allowlist; identical byte content at another
      path does not grant approval and fields are never merged by content.
    - **Window placement**: row/column coordinates for a concrete projection
      (width and window start), computed per view and never fed back into the
      stable source range.

    Use :meth:`open` to parse a structure type directly from a device file or
    bytes at a registered base offset, or construct the index from an already
    parsed :class:`~dissect.cstruct.types.structure.Structure` instance.
    """

    def __init__(
        self,
        obj: Structure | type[Structure],
        *,
        source: Any = None,
        base_offset: int = 0,
        approved: Any = (),
    ) -> None:
        source_obj = _Source.coerce(source)

        if isinstance(obj, type) and issubclass(obj, Structure):
            # Convenience form: EvidenceIndex(SomeRecord, source=path_or_bytes, base_offset=...)
            # Parses from the bound source exactly like :meth:`open`.
            if source_obj is None:
                raise EvidenceLocationError(
                    "EvidenceIndex with a structure class requires source material (file path or bytes); "
                    "pass a parsed Structure instance instead to index an already parsed object"
                )
            if source_obj.kind == "file":
                with open(source_obj.path, "rb") as handle:  # noqa: PTH123
                    handle.seek(int(base_offset))
                    parsed = obj(handle)
            else:
                parsed = obj(source_obj.data)
            obj = parsed
        elif not isinstance(obj, Structure):
            raise TypeError(
                "EvidenceIndex expects a parsed Structure instance or a Structure class with source material; "
                "use EvidenceIndex.open(struct_type, source, ...) to parse from a device file or bytes"
            )

        self._obj = obj
        self._base_offset = int(base_offset)
        self._source = source_obj
        if isinstance(approved, FieldApproval):
            self._approval = approved
        elif isinstance(approved, str):
            self._approval = FieldApproval([approved])
        else:
            self._approval = FieldApproval(approved)

        self._records = _build_records(obj, self._base_offset)
        for record in self._records:
            record["approved"] = self._approval.allows(record["path"])
        self._by_path = {record["path"]: record for record in self._records}

    @classmethod
    def open(
        cls,
        struct_type: type[Structure],
        source: Any,
        *,
        base_offset: int = 0,
        approved: Any = (),
    ) -> EvidenceIndex:
        """Parse ``struct_type`` from ``source`` at ``base_offset`` and index the result.

        ``source`` is a device file path or the complete source bytes. For a file,
        the handle is seeked to ``base_offset`` before parsing; for bytes the parser
        reads from the start of the material, so pass the whole source image and use
        ``base_offset`` as the registered position of the structure within it.
        """
        source_obj = _Source.coerce(source)
        if source_obj is None:
            raise EvidenceLocationError("EvidenceIndex.open requires source material")

        if source_obj.kind == "file":
            with open(source_obj.path, "rb") as handle:  # noqa: PTH123
                handle.seek(base_offset)
                obj = struct_type(handle)
        else:
            obj = struct_type(source_obj.data)

        return cls(obj, source=source_obj, base_offset=base_offset, approved=approved)

    @property
    def obj(self) -> Structure:
        """The parsed structure instance backing this index."""
        return self._obj

    @property
    def base_offset(self) -> int:
        """Absolute source offset where the indexed root structure starts."""
        return self._base_offset

    @property
    def approval(self) -> FieldApproval:
        return self._approval

    @property
    def fields(self) -> list[dict[str, Any]]:
        """All indexed field records in definition order, including internal fields."""
        return self._records

    def paths(self) -> tuple[str, ...]:
        return tuple(self._by_path)

    def get(self, path: str) -> dict[str, Any]:
        """Return the record for ``path`` or raise :class:`UnknownFieldPath`."""
        try:
            return self._by_path[path]
        except KeyError:
            raise UnknownFieldPath(
                f"Unknown evidence field path {path!r}; known paths: {', '.join(self._by_path)}"
            ) from None

    def is_approved(self, path: str) -> bool:
        return self._approval.allows(path)

    def placement_for(
        self,
        path_or_record: str | dict[str, Any],
        *,
        width: int,
        window_start: int | None = None,
        window_length: int | None = None,
    ) -> dict[str, Any]:
        """Compute the current-window placement of a field (approved or internal)."""
        record = self.get(path_or_record) if isinstance(path_or_record, str) else path_or_record
        window_start = self._base_offset if window_start is None else window_start
        return compute_placement(
            record,
            width=width,
            window_start=window_start,
            window_length=window_length,
        )

    def _content_fingerprint(self, record: dict[str, Any]) -> dict[str, Any]:
        if self._source is not None and isinstance(record.get("offset"), int) and record.get("length"):
            raw = self._source.read_range(record["offset"], record["length"])
            provenance = "source-range"
        else:
            raw = bytes(_resolve_parsed_value(self._obj, record["path"]))
            provenance = "parsed-value"
        return {
            "hex": raw.hex(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "provenance": provenance,
        }

    def reference(self, path: str) -> dict[str, Any]:
        """Build the stable, approvable reference for an approved field.

        The reference binds the field path to its absolute source range, the source
        fingerprint and the field-content fingerprint. Referencing an unapproved
        (internal) field raises :class:`FieldNotApproved`.
        """
        record = self.get(path)
        if not record["approved"]:
            raise FieldNotApproved(
                f"Field {path!r} is not on the approved evidence allowlist; "
                "its location is retained in the internal index but it cannot be exported as approved evidence"
            )

        content = self._content_fingerprint(record)
        if self._source is not None:
            source_descriptor = self._source.descriptor(self._base_offset)
        else:
            source_descriptor = {"kind": "unbound", "base_offset": self._base_offset}
        source_id = (source_descriptor.get("sha256") or "parsed")[:16]
        locator = (
            f"{_LOCATOR_PREFIX}/{source_id}/{record['path']}"
            f"@{record['offset']:08x}+{record['length']}"
        )
        return {
            "schema": REFERENCE_SCHEMA,
            "locator": locator,
            "source": source_descriptor,
            "field": {
                key: record[key]
                for key in ("path", "name", "type", "kind", "offset", "relative_offset", "length", "end")
                if key in record
            },
            "content": content,
            "approval": {
                "approved": True,
                "policy": "path-allowlist-exact-or-prefix",
                "approved_paths": self._approval.paths,
            },
        }

    def _window_data(
        self,
        window_start: int,
        window_length: int | None,
        data: bytes | bytearray | memoryview | None,
    ) -> bytes | None:
        if data is not None:
            return bytes(data)
        if self._source is not None and window_length is not None:
            return self._source.read_range(window_start, window_length)
        return None

    def project(
        self,
        path: str | None = None,
        *,
        width: int = 16,
        window_start: int | None = None,
        window_length: int | None = None,
        data: bytes | bytearray | memoryview | None = None,
        color: bool = False,
    ) -> dict[str, Any]:
        """Project one field (or the whole window) onto a presentation window.

        The returned dict contains the window parameters, machine-readable placements
        and a plain width-configurable hex rendering. Coordinates are never colored or
        cropped away: clipping is reported per row in the placement.
        """
        resolved_start = self._base_offset if window_start is None else window_start

        if path is None:
            placements = [
                compute_placement(
                    record,
                    width=width,
                    window_start=resolved_start,
                    window_length=window_length,
                )
                for record in self._records
                if isinstance(record.get("offset"), int) and isinstance(record.get("length"), int)
            ]
            window_data = self._window_data(resolved_start, window_length, data)
            rendered = (
                render_window(window_data, width=width, offset=resolved_start) if window_data is not None else None
            )
            return {
                "schema": PROJECTION_SCHEMA,
                "window": {
                    "width": width,
                    "start": resolved_start,
                    "length": len(window_data) if window_data is not None else window_length,
                },
                "placements": placements,
                "rendered": rendered,
            }

        record = self.get(path)
        placement = compute_placement(
            record,
            width=width,
            window_start=resolved_start,
            window_length=window_length,
        )
        window_data = self._window_data(resolved_start, window_length, data)
        rendered = render_window(window_data, width=width, offset=resolved_start) if window_data is not None else None
        rendered_color = None
        if color and window_data is not None and isinstance(record.get("offset"), int):
            highlight_color = DUMP_COLORS[len(record["path"]) % len(DUMP_COLORS)][1]
            rendered_color = render_window(
                window_data,
                width=width,
                offset=resolved_start,
                highlights=[(record["offset"], record["end"], highlight_color)],
                color=True,
            )

        return {
            "schema": PROJECTION_SCHEMA,
            "path": path,
            "window": {
                "width": width,
                "start": resolved_start,
                "length": len(window_data) if window_data is not None else window_length,
            },
            "placement": placement,
            "rendered": rendered,
            "rendered_color": rendered_color,
        }

    def export(
        self,
        path: str,
        *,
        width: int = 16,
        window_start: int | None = None,
        window_length: int | None = None,
        data: bytes | bytearray | memoryview | None = None,
        color: bool = False,
    ) -> dict[str, Any]:
        """Export one approved nested field as a report entry.

        Combines the stable :meth:`reference` (absolute source range plus fingerprints)
        with the :meth:`project` window placement and rendering for one concrete view.
        Raises :class:`FieldNotApproved` for internal-only fields.
        """
        record = self.get(path)
        if not record["approved"]:
            raise FieldNotApproved(
                f"Field {path!r} is internal-only and is not an approved evidence field"
            )
        projection = self.project(
            path,
            width=width,
            window_start=window_start,
            window_length=window_length,
            data=data,
            color=color,
        )
        reference = self.reference(path)
        return {
            "schema": EXPORT_SCHEMA,
            "reference": reference,
            "field": reference["field"],
            "placement": projection["placement"],
            "window": projection["window"],
            "rendered": projection["rendered"],
            "rendered_color": projection["rendered_color"],
        }

    def backcheck(
        self,
        reference: dict[str, Any] | str,
        *,
        source: Any = None,
    ) -> dict[str, Any]:
        """Re-read the original source segment for a reference or an approved path."""
        if isinstance(reference, str):
            reference = self.reference(reference)
        return backcheck_reference(reference, source=source if source is not None else self._source)

    def to_dict(self) -> dict[str, Any]:
        """Return the full JSON-serializable index catalog, including internal fields."""
        try:
            root_size = len(self._obj) if self._obj.__class__.__size__ is None else self._obj.__class__.__size__
        except Exception:  # noqa: BLE001 - size is best-effort metadata
            root_size = None
        return {
            "schema": INDEX_SCHEMA,
            "source": (
                self._source.descriptor(self._base_offset)
                if self._source is not None
                else {"kind": "unbound", "base_offset": self._base_offset}
            ),
            "root": {
                "type": self._obj.__class__.__name__,
                "kind": "union" if isinstance(self._obj, Union) else "struct",
                "size": root_size,
            },
            "approval": {"policy": "path-allowlist-exact-or-prefix", "approved_paths": self._approval.paths},
            "fields": self._records,
        }


def build_evidence_index(
    obj: Structure,
    *,
    source: Any = None,
    base_offset: int = 0,
    approved: Any = (),
) -> EvidenceIndex:
    """Convenience wrapper around :class:`EvidenceIndex` construction."""
    return EvidenceIndex(obj, source=source, base_offset=base_offset, approved=approved)


def export_evidence(
    obj: Structure,
    path: str,
    *,
    source: Any = None,
    base_offset: int = 0,
    approved: Any = (),
    width: int = 16,
    window_start: int | None = None,
    window_length: int | None = None,
    data: bytes | bytearray | memoryview | None = None,
    color: bool = False,
) -> dict[str, Any]:
    """Build an index for a parsed structure and export one approved field projection."""
    return EvidenceIndex(
        obj,
        source=source,
        base_offset=base_offset,
        approved=approved,
    ).export(
        path,
        width=width,
        window_start=window_start,
        window_length=window_length,
        data=data,
        color=color,
    )
