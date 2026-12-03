"""Offline reconciliation of generated type descriptions and approved definitions.

The security review workflow checks the type descriptions (``*.pyi`` stubs) shipped in a
deployment package against the approved device definition tree (``*.cs`` files).

This module is deliberately offline and does **not** import or execute any deployment
package code:

* The bundled description is parsed as data with :mod:`ast` (the same artifact that
  ``dissect.cstruct.tools.stubgen`` produces through its preserved ``cstruct-stubgen`` entry).
* The approved definitions are parsed into local type objects with
  :class:`dissect.cstruct.cstruct.cstruct`, which the reviewer can inspect directly.
* Every disclosed structure and alias is bound to the exact approved definition file and
  line. Identity is content based (SHA-256 of each definition file plus logical relative
  paths), so moving the whole approved tree to another directory does not change a verdict.
* The transitive reference closure and canonical layout fingerprints make an indirect
  dependency layout change visible even when the outermost structure name is unchanged.

The :func:`run_verify` / :func:`run_inspect` API and the ``cstruct-audit`` command line are
the supported entry points. The original ``cstruct-stubgen`` generation entry point is
untouched; the optional text cross-check reuses ``stubgen.generate_cstruct_stub`` as the
generator oracle for the approved type objects.
"""

from __future__ import annotations

import argparse
import ast
import dataclasses
import difflib
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dissect.cstruct.cstruct import cstruct
from dissect.cstruct.lexer import TokenType, tokenize
from dissect.cstruct.tools import stubgen
from dissect.cstruct.types import (
    BaseArray,
    BaseType,
    CharArray,
    Enum,
    Flag,
    Pointer,
    Structure,
    WcharArray,
)
from dissect.cstruct.types.structure import Union

REPORT_FORMAT_VERSION = 1

MATCH = "MATCH"
MISMATCH = "MISMATCH"
INSPECT = "INSPECT"
ERROR = "ERROR"

SEVERITY_MISMATCH = "mismatch"
SEVERITY_MISSING = "missing"
SEVERITY_ERROR = "error"
SEVERITY_INFO = "info"

_LIBRARY_TYPE_NAMES = {
    "Array",
    "Pointer",
    "CharArray",
    "WcharArray",
    "Structure",
    "Union",
    "Enum",
    "Flag",
    "cstruct",
}


class AuditError(Exception):
    """Raised when the audit cannot build a trustworthy comparison."""


# ---------------------------------------------------------------------------
# Source attribution for the original definition text
# ---------------------------------------------------------------------------


@dataclass
class SourceRef:
    """Location of a declaration inside the approved definition tree."""

    file: str | None = None
    """Logical POSIX path relative to the approved root (independent of move)."""

    line: int | None = None
    """1-based line of the declaration start."""

    kind: str | None = None
    """Declaration kind: ``struct``, ``union``, ``enum``, ``flag`` or ``typedef``."""

    name: str | None = None
    """Declared type or alias name."""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class Declaration:
    """A top-level declaration scanned from one definition file."""

    kind: str
    name: str | None
    line: int
    end_line: int
    snippet: str


def scan_declarations(text: str) -> list[Declaration]:
    """Scan top-level type declarations using the cstruct lexer.

    The scan is intentionally lightweight: it reuses the real lexer so token boundaries
    match the definition language, and tracks brace depth to find declaration spans and
    their source lines. It does not parse or compile the definitions itself.
    """
    tokens = tokenize(text)
    lines = text.splitlines()
    declarations: list[Declaration] = []
    index = 0

    while index < len(tokens):
        token = tokens[index]

        if token.type == TokenType.LBRACE:
            index += 1
            continue
        if token.type == TokenType.RBRACE:
            index += 1
            continue

        if token.type in (TokenType.STRUCT, TokenType.UNION, TokenType.ENUM, TokenType.FLAG):
            kind = token.value
            start_line = token.line
            name: str | None = None
            cursor = index + 1

            # `struct Name {` / `enum Name : uint8 {` carry the name immediately after the
            # keyword; an anonymous declaration (`struct {`) has a brace there instead.
            if cursor < len(tokens) and tokens[cursor].type == TokenType.IDENTIFIER:
                name = tokens[cursor].value

            brace_index = cursor
            while brace_index < len(tokens) and tokens[brace_index].type not in (
                TokenType.LBRACE,
                TokenType.SEMICOLON,
            ):
                brace_index += 1

            end_line = start_line
            if brace_index < len(tokens) and tokens[brace_index].type == TokenType.LBRACE:
                depth = 0
                scan = brace_index
                while scan < len(tokens):
                    if tokens[scan].type == TokenType.LBRACE:
                        depth += 1
                    elif tokens[scan].type == TokenType.RBRACE:
                        depth -= 1
                        if depth == 0:
                            end_line = tokens[scan].line
                            scan += 1
                            if scan < len(tokens) and tokens[scan].type == TokenType.SEMICOLON:
                                end_line = tokens[scan].line
                                scan += 1
                            break
                    scan += 1
                index = scan
            else:
                index = brace_index + 1 if brace_index < len(tokens) else len(tokens)

            snippet = "\n".join(lines[start_line - 1 : end_line]) if lines else ""
            declarations.append(Declaration(kind, name, start_line, end_line, snippet))
            continue

        if token.type == TokenType.TYPEDEF:
            start_line = token.line
            scan = index + 1
            brace_depth = 0
            semicolon_index: int | None = None

            while scan < len(tokens):
                if tokens[scan].type == TokenType.LBRACE:
                    brace_depth += 1
                elif tokens[scan].type == TokenType.RBRACE:
                    brace_depth = max(0, brace_depth - 1)
                elif tokens[scan].type == TokenType.SEMICOLON and brace_depth == 0:
                    semicolon_index = scan
                    break
                scan += 1

            end_line = tokens[semicolon_index].line if semicolon_index is not None else start_line
            span_end = semicolon_index if semicolon_index is not None else len(tokens) - 1

            # Declarator names are depth-zero identifiers immediately followed by `;`, `,`
            # or `[` (array declarator). Base type words are followed by another identifier
            # or a pointer star and are therefore excluded.
            alias_names: list[str] = []
            depth = 0
            for pos in range(index + 1, span_end):
                current = tokens[pos]
                if current.type == TokenType.LBRACE:
                    depth += 1
                    continue
                if current.type == TokenType.RBRACE:
                    depth = max(0, depth - 1)
                    continue
                if depth != 0 or current.type != TokenType.IDENTIFIER:
                    continue
                following = tokens[pos + 1] if pos + 1 < len(tokens) else None
                if following is not None and following.type in (
                    TokenType.SEMICOLON,
                    TokenType.COMMA,
                    TokenType.LBRACKET,
                ):
                    alias_names.append(current.value)

            snippet = "\n".join(lines[start_line - 1 : end_line]) if lines else ""
            declarations.extend(
                Declaration("typedef", alias_name, start_line, end_line, snippet)
                for alias_name in (alias_names or [None])
            )

            index = span_end + 1
            continue

        index += 1

    return declarations


# ---------------------------------------------------------------------------
# Approved definition catalog (content-addressed, move independent)
# ---------------------------------------------------------------------------


@dataclass
class DefinitionFile:
    logical_path: str
    path: Path
    sha256: str
    text: str
    declarations: list[Declaration] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "logical_path": self.logical_path,
            "path": str(self.path),
            "sha256": self.sha256,
            "declarations": [
                {"kind": d.kind, "name": d.name, "line": d.line, "end_line": d.end_line} for d in self.declarations
            ],
        }


@dataclass
class ApprovedCatalog:
    root: Path
    files: list[DefinitionFile]
    cs: cstruct
    builtin_names: set[str]
    load_order: list[str]
    source_index: dict[str, SourceRef]
    alias_targets: dict[str, str]
    alias_usages: dict[str, list[dict[str, Any]]]
    conflicts: list[str] = field(default_factory=list)

    @property
    def content_fingerprint(self) -> str:
        digest = hashlib.sha256()
        for definition_file in self.files:
            digest.update(definition_file.logical_path.encode("utf-8"))
            digest.update(b"\0")
            digest.update(bytes.fromhex(definition_file.sha256))
            digest.update(b"\0")
        return digest.hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": str(self.root),
            "content_fingerprint": self.content_fingerprint,
            "load_order": self.load_order,
            "files": [definition_file.to_dict() for definition_file in self.files],
            "aliases": [
                {
                    "name": name,
                    "target": target,
                    "source": self.source_index.get(name).to_dict() if self.source_index.get(name) else None,
                }
                for name, target in sorted(self.alias_targets.items())
            ],
            "alias_usages": self.alias_usages,
            "conflicts": self.conflicts,
        }


def _logical_path(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def _collect_definition_paths(approved: Path) -> list[Path]:
    if approved.is_file():
        return [approved]
    if not approved.is_dir():
        raise AuditError(f"批准定义目录不存在: {approved}")
    return sorted((path for path in approved.rglob("*.cs") if path.is_file()), key=lambda p: p.as_posix())


def _dependency_order(files: list[DefinitionFile]) -> list[str]:
    """Order files so referenced definitions are parsed before their users.

    cstruct pre-registers a named struct when its opening brace is parsed, so a file that
    references another file's types must be loaded after the defining file. The ordering is
    derived from the declarations and identifier uses in the definition text.
    """
    declared: dict[str, set[str]] = {}
    used: dict[str, set[str]] = {}
    for definition_file in files:
        names = {d.name for d in definition_file.declarations if d.name}
        declared[definition_file.logical_path] = names
        identifiers = {token.value for token in tokenize(definition_file.text) if token.type == TokenType.IDENTIFIER}
        used[definition_file.logical_path] = identifiers

    names_to_files: dict[str, str] = {}
    for logical_path, names in declared.items():
        for name in names:
            names_to_files.setdefault(name, logical_path)

    dependencies: dict[str, set[str]] = {f.logical_path: set() for f in files}
    for definition_file in files:
        for identifier in used[definition_file.logical_path]:
            owner = names_to_files.get(identifier)
            if owner is not None and owner != definition_file.logical_path:
                dependencies[definition_file.logical_path].add(owner)

    # Kahn topological sort with stable logical-path tie breaking.
    ordered: list[str] = []
    remaining = set(dependencies)
    while remaining:
        ready = sorted(path for path in remaining if all(dep in ordered for dep in dependencies[path]))
        if not ready:
            # Cycle: fall back to lexical order and let the parser report the precise error.
            return [definition_file.logical_path for definition_file in files]
        chosen = ready[0]
        ordered.append(chosen)
        remaining.remove(chosen)
    return ordered


def load_catalog(approved: Path | str) -> ApprovedCatalog:
    """Load and index an approved definition tree without executing any package code."""
    root = Path(approved)
    paths = _collect_definition_paths(root)
    if not paths:
        raise AuditError(f"批准定义目录中没有 *.cs 定义文件: {root}")

    files: list[DefinitionFile] = []
    for path in paths:
        raw = path.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AuditError(f"定义文件不是 UTF-8 文本: {path}: {exc}") from exc
        logical_path = _logical_path(root if root.is_dir() else path.parent, path)
        files.append(
            DefinitionFile(
                logical_path=logical_path,
                path=path,
                sha256=hashlib.sha256(raw).hexdigest(),
                text=text,
                declarations=scan_declarations(text),
            )
        )

    load_order = _dependency_order(files)
    files_by_logical = {definition_file.logical_path: definition_file for definition_file in files}

    cs = cstruct()
    for logical_path in load_order:
        definition_file = files_by_logical[logical_path]
        try:
            cs.load(definition_file.text)
        except Exception as exc:
            raise AuditError(f"批准定义解析失败 ({logical_path}): {type(exc).__name__}: {exc}") from exc

    empty_cs = cstruct()
    builtin_names = set(empty_cs.types)

    source_index: dict[str, SourceRef] = {}
    conflicts: list[str] = []
    for definition_file in files:
        for declaration in definition_file.declarations:
            if not declaration.name:
                continue
            ref = SourceRef(
                file=definition_file.logical_path,
                line=declaration.line,
                kind=declaration.kind,
                name=declaration.name,
            )
            if declaration.name in source_index and source_index[declaration.name] != ref:
                conflicts.append(
                    f"定义名 {declaration.name!r} 出现在多个批准文件: "
                    f"{source_index[declaration.name].file} 与 {definition_file.logical_path}"
                )
            source_index.setdefault(declaration.name, ref)

    alias_targets: dict[str, str] = {}
    for name, type_object in cs.types.items():
        if name in builtin_names:
            continue
        canonical_name = getattr(type_object, "__name__", name)
        if canonical_name != name:
            alias_targets[name] = canonical_name

    alias_usages = _scan_alias_usages(files, alias_targets, source_index)

    return ApprovedCatalog(
        root=root.resolve() if root.exists() else root,
        files=files,
        cs=cs,
        builtin_names=builtin_names,
        load_order=load_order,
        source_index=source_index,
        alias_targets=alias_targets,
        alias_usages=alias_usages,
        conflicts=conflicts,
    )


def _scan_alias_usages(
    files: list[DefinitionFile],
    alias_targets: dict[str, str],
    source_index: dict[str, SourceRef],
) -> dict[str, list[dict[str, Any]]]:
    """Record where each declared alias is actually used in the original text."""
    alias_names = set(alias_targets)
    usages: dict[str, list[dict[str, Any]]] = {name: [] for name in alias_names}
    for definition_file in files:
        tokens = tokenize(definition_file.text)
        lines = definition_file.text.splitlines()
        for index, token in enumerate(tokens):
            if token.type != TokenType.IDENTIFIER or token.value not in alias_names:
                continue
            ref = source_index.get(token.value)
            # Skip the alias declarator itself (the name after typedef).
            if ref is not None and ref.file == definition_file.logical_path and ref.line == token.line:
                # A typedef line may mention the alias once as declarator; field uses on the
                # same line are not expected, so skip only when this is the typedef declaration.
                line_text = lines[token.line - 1] if token.line <= len(lines) else ""
                if "typedef" in line_text:
                    continue
            following = tokens[index + 1] if index + 1 < len(tokens) else None
            field_name = None
            if following is not None and following.type == TokenType.IDENTIFIER:
                field_name = following.value
            elif following is not None and following.type == TokenType.STAR:
                after_star = tokens[index + 2] if index + 2 < len(tokens) else None
                if after_star is not None and after_star.type == TokenType.IDENTIFIER:
                    field_name = after_star.value
            usages[token.value].append(
                {
                    "file": definition_file.logical_path,
                    "line": token.line,
                    "field": field_name,
                    "context": lines[token.line - 1].strip() if token.line <= len(lines) else "",
                }
            )
    return {name: uses for name, uses in usages.items() if uses}


# ---------------------------------------------------------------------------
# Canonical type-object model and reference graph
# ---------------------------------------------------------------------------


def classify_type(type_object: type[BaseType]) -> str:
    if issubclass(type_object, Union):
        return "union"
    if issubclass(type_object, Structure):
        return "struct"
    if issubclass(type_object, Flag):
        return "flag"
    if issubclass(type_object, Enum):
        return "enum"
    if issubclass(type_object, WcharArray):
        return "wchararray"
    if issubclass(type_object, CharArray):
        return "chararray"
    if issubclass(type_object, Pointer):
        return "pointer"
    if issubclass(type_object, BaseArray):
        return "array"
    if issubclass(type_object, BaseType):
        return "primitive"
    return "unknown"


def _array_count_signature(array_type: type[BaseArray]) -> str:
    if getattr(array_type, "__null_terminated__", False):
        return "[]"
    count = getattr(array_type, "__num_entries__", None)
    if isinstance(count, int):
        return f"[{count}]"
    expression = getattr(count, "expression", None)
    if expression is not None:
        return f"[{expression}]"
    return "[]"


def canonical_signature(type_object: type[BaseType]) -> str:
    """Render the full canonical layout signature including wrappers and counts."""
    if issubclass(type_object, CharArray):
        size = getattr(type_object, "__size__", None)
        return f"CharArray[{size}]" if size is not None else "CharArray[]"
    if issubclass(type_object, WcharArray):
        size = getattr(type_object, "__size__", None)
        return f"WcharArray[{size}]" if size is not None else "WcharArray[]"
    if issubclass(type_object, Pointer):
        return f"pointer<{canonical_signature(type_object.__type__)}>"
    if issubclass(type_object, BaseArray):
        return f"{canonical_signature(type_object.__type__)}{_array_count_signature(type_object)}"
    return getattr(type_object, "__name__", type(type_object).__name__)


@dataclass
class FieldLayout:
    name: str
    signature: str
    projection: str
    wrappers: list[str]
    terminal: str
    terminal_kind: str
    bits: int | None
    size: int | None
    source: SourceRef | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "signature": self.signature,
            "projection": self.projection,
            "wrappers": self.wrappers,
            "terminal": self.terminal,
            "terminal_kind": self.terminal_kind,
            "bits": self.bits,
            "size": self.size,
            "source": self.source.to_dict() if self.source else None,
        }


@dataclass
class TypeInfo:
    name: str
    kind: str
    source: SourceRef | None
    aliases: list[str]
    fields: list[FieldLayout]
    members: list[dict[str, Any]]
    size: int | None
    digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "source": self.source.to_dict() if self.source else None,
            "aliases": self.aliases,
            "size": self.size,
            "digest": self.digest,
            "fields": [field.to_dict() for field in self.fields],
            "members": self.members,
        }


@dataclass
class ReferenceEdge:
    owner: str
    field: str
    target: str
    target_kind: str
    wrappers: list[str]
    source: SourceRef | None
    alias_spelling: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "field": self.field,
            "target": self.target,
            "target_kind": self.target_kind,
            "wrappers": self.wrappers,
            "source": self.source.to_dict() if self.source else None,
            "alias_spelling": self.alias_spelling,
        }


def _projection_signature(type_object: type[BaseType]) -> str:
    """Render the type hint shape that stubgen would emit, with prefixes stripped."""
    if issubclass(type_object, CharArray):
        return "CharArray"
    if issubclass(type_object, WcharArray):
        return "WcharArray"
    if issubclass(type_object, Pointer):
        return f"Pointer({_projection_signature(type_object.__type__)})"
    if issubclass(type_object, BaseArray):
        return f"Array({_projection_signature(type_object.__type__)})"
    return getattr(type_object, "__name__", type(type_object).__name__)


def _unwrap_field_type(
    type_object: type[BaseType],
) -> tuple[list[str], type[BaseType]]:
    wrappers: list[str] = []
    current = type_object
    while True:
        if issubclass(current, CharArray):
            wrappers.append("chararray")
            return wrappers, current
        if issubclass(current, WcharArray):
            wrappers.append("wchararray")
            return wrappers, current
        if issubclass(current, Pointer):
            wrappers.append("pointer")
            current = current.__type__
        elif issubclass(current, BaseArray):
            wrappers.append("array")
            current = current.__type__
        else:
            return wrappers, current


def _type_node(type_object: type[BaseType], seen: set[int]) -> dict[str, Any]:
    object_id = id(type_object)
    name = getattr(type_object, "__name__", type(type_object).__name__)
    if object_id in seen:
        return {"ref": name}
    seen.add(object_id)

    kind = classify_type(type_object)
    node: dict[str, Any] = {"kind": kind, "name": name}
    size = getattr(type_object, "__size__", None)
    if size is not None:
        node["size"] = size

    if kind in ("struct", "union"):
        node["fields"] = [
            {
                "name": field_layout.name,
                "type": canonical_signature(field_layout.type),
                "bits": field_layout.bits,
            }
            for field_layout in type_object.__members__.values()
        ]
    elif kind in ("enum", "flag"):
        members = []
        for member_name, member in type_object.__members__.items():
            value = getattr(member, "value", member)
            members.append({"name": member_name, "value": value if isinstance(value, int) else str(value)})
        node["members"] = members
    return node


def compute_layout_digest(cs: cstruct, roots: list[str]) -> str:
    """Digest the transitive real field layout reachable from the outer names."""
    reachable: dict[str, type[BaseType]] = {}
    stack = list(roots)
    seen_objects: set[int] = set()
    while stack:
        name = stack.pop()
        type_object = cs.types.get(name)
        if type_object is None or id(type_object) in seen_objects:
            continue
        seen_objects.add(id(type_object))
        canonical = getattr(type_object, "__name__", name)
        reachable[canonical] = type_object

        if issubclass(type_object, Structure):
            for field in type_object.__members__.values():
                _, terminal = _unwrap_field_type(field.type)
                terminal_name = getattr(terminal, "__name__", None)
                if terminal_name is not None and terminal_name in cs.types:
                    stack.append(terminal_name)
    nodes = {name: _type_node(type_object, set()) for name, type_object in sorted(reachable.items())}
    payload = json.dumps(nodes, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class TypeGraph:
    types: dict[str, TypeInfo]
    edges: list[ReferenceEdge]
    roots: list[str]
    digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "roots": self.roots,
            "layout_digest": self.digest,
            "types": [info.to_dict() for info in self.types.values()],
            "edges": [edge.to_dict() for edge in self.edges],
        }


def build_type_graph(catalog: ApprovedCatalog, outers: list[str]) -> TypeGraph:
    cs = catalog.cs
    alias_by_target: dict[str, list[str]] = {}
    for alias_name, target_name in catalog.alias_targets.items():
        alias_by_target.setdefault(target_name, []).append(alias_name)

    type_infos: dict[str, TypeInfo] = {}
    edges: list[ReferenceEdge] = []

    def ensure_type(name: str) -> TypeInfo | None:
        if name in type_infos:
            return type_infos[name]
        type_object = cs.types.get(name)
        if type_object is None:
            return None
        canonical = getattr(type_object, "__name__", name)
        if canonical != name and canonical in type_infos:
            return type_infos[canonical]

        kind = classify_type(type_object)
        source = catalog.source_index.get(canonical) or catalog.source_index.get(name)
        fields: list[FieldLayout] = []
        members: list[dict[str, Any]] = []

        if kind in ("struct", "union"):
            for field_name, member_field in type_object.__members__.items():
                wrappers, terminal = _unwrap_field_type(member_field.type)
                terminal_name = getattr(terminal, "__name__", type(terminal).__name__)
                terminal_kind = classify_type(terminal)
                terminal_source = catalog.source_index.get(terminal_name)
                fields.append(
                    FieldLayout(
                        name=field_name,
                        signature=canonical_signature(member_field.type),
                        projection=_projection_signature(member_field.type),
                        wrappers=wrappers,
                        terminal=terminal_name,
                        terminal_kind=terminal_kind,
                        bits=member_field.bits,
                        size=getattr(member_field.type, "__size__", None),
                        source=terminal_source,
                    )
                )
        elif kind in ("enum", "flag"):
            for member_name, member in type_object.__members__.items():
                value = getattr(member, "value", member)
                members.append({"name": member_name, "value": value if isinstance(value, int) else str(value)})

        digest_payload = json.dumps(
            _type_node(type_object, set()),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        digest = hashlib.sha256(digest_payload.encode()).hexdigest()

        info = TypeInfo(
            name=canonical,
            kind=kind,
            source=source,
            aliases=sorted(alias_by_target.get(canonical, [])),
            fields=fields,
            members=members,
            size=getattr(type_object, "__size__", None),
            digest=digest,
        )
        type_infos[canonical] = info

        if kind in ("struct", "union"):
            for field_layout in fields:
                if field_layout.terminal_kind in ("struct", "union", "enum", "flag"):
                    edges.append(
                        ReferenceEdge(
                            owner=canonical,
                            field=field_layout.name,
                            target=field_layout.terminal,
                            target_kind=field_layout.terminal_kind,
                            wrappers=field_layout.wrappers,
                            source=field_layout.source,
                        )
                    )
                    ensure_type(field_layout.terminal)
        return info

    roots = list(outers)
    for outer in roots:
        resolved = cs.types.get(outer)
        if resolved is not None:
            ensure_type(getattr(resolved, "__name__", outer))

    digest = compute_layout_digest(cs, [getattr(cs.types.get(o), "__name__", o) for o in roots if o in cs.types])
    return TypeGraph(types=type_infos, edges=edges, roots=roots, digest=digest)


def impact_paths(graph: TypeGraph, changed_type: str, outer: str) -> list[str]:
    """Return human-readable reference chains from an outer structure to a changed type."""
    adjacency: dict[str, list[tuple[str, str]]] = {}
    for edge in graph.edges:
        adjacency.setdefault(edge.owner, []).append((edge.target, edge.field))

    results: list[str] = []
    queue: list[tuple[str, list[str]]] = [(outer, [outer])]
    visited: set[tuple[str, str]] = set()
    while queue:
        current, chain = queue.pop(0)
        if current == changed_type:
            results.append(" → ".join(chain))
            continue
        for target, field_name in adjacency.get(current, []):
            key = (current, target)
            if key in visited:
                continue
            visited.add(key)
            queue.append((target, [*chain, f"{field_name}:{target}"]))
    return results


def find_field_source(
    catalog: ApprovedCatalog,
    owner_type: str,
    field_name: str,
) -> SourceRef | None:
    """Locate the exact source line of a field declaration in the owner's definition file."""
    owner_ref = catalog.source_index.get(owner_type)
    if owner_ref is None or owner_ref.file is None:
        return owner_ref
    definition_file = next(
        (candidate for candidate in catalog.files if candidate.logical_path == owner_ref.file),
        None,
    )
    if definition_file is None:
        return owner_ref

    pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(field_name)}(?![A-Za-z0-9_])\s*(\[|;|:|,|\*)")
    for line_number, line in enumerate(definition_file.text.splitlines(), start=1):
        if pattern.search(line):
            return SourceRef(
                file=owner_ref.file,
                line=line_number,
                kind="field",
                name=field_name,
            )
    return owner_ref


# ---------------------------------------------------------------------------
# Parsing the shipped stub description (AST only, never executed)
# ---------------------------------------------------------------------------


@dataclass
class StubRef:
    module: str | None
    name: str
    wrapper: str | None
    args: list[StubRef]
    raw: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class StubField:
    name: str
    ref: StubRef
    line: int


@dataclass
class StubClass:
    name: str
    kind: str
    base: str | None
    line: int
    fields: list[StubField] = field(default_factory=list)
    enum_members: list[str] = field(default_factory=list)
    nested: list[StubClass] = field(default_factory=list)


@dataclass
class StubAlias:
    name: str
    target: StubRef
    line: int


@dataclass
class DescriptionModel:
    path: Path
    sha256: str
    text: str
    container_names: list[str]
    instance_alias: str | None
    aliases: dict[str, StubAlias]
    classes: dict[str, StubClass]
    class_order: list[str]
    parse_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "sha256": self.sha256,
            "container_names": self.container_names,
            "instance_alias": self.instance_alias,
            "aliases": {
                name: {"line": alias.line, "target": alias.target.to_dict()} for name, alias in self.aliases.items()
            },
            "classes": [
                {
                    "name": cls.name,
                    "kind": cls.kind,
                    "base": cls.base,
                    "line": cls.line,
                    "fields": [{"name": f.name, "line": f.line, "ref": f.ref.to_dict()} for f in cls.fields],
                    "enum_members": cls.enum_members,
                }
                for cls in (self.classes[name] for name in self.class_order)
            ],
        }


def _parse_ref(node: ast.AST) -> StubRef:
    raw = ast.unparse(node)
    if isinstance(node, ast.Subscript):
        base = _parse_ref(node.value)
        slice_node = node.slice
        if isinstance(slice_node, ast.Tuple):
            args = [_parse_ref(element) for element in slice_node.elts]
        else:
            args = [_parse_ref(slice_node)]
        return StubRef(module=base.module, name=base.name, wrapper=base.name, args=args, raw=raw)
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name):
            return StubRef(module=node.value.id, name=node.attr, wrapper=None, args=[], raw=raw)
        inner = _parse_ref(node.value)
        module = f"{inner.module}.{inner.name}" if inner.module else inner.name
        return StubRef(module=module, name=node.attr, wrapper=None, args=[], raw=raw)
    if isinstance(node, ast.Name):
        return StubRef(module=None, name=node.id, wrapper=None, args=[], raw=raw)
    return StubRef(module=None, name=raw, wrapper=None, args=[], raw=raw)


def _stub_class_kind(node: ast.ClassDef) -> tuple[str, str | None]:
    for base in node.bases:
        if isinstance(base, ast.Attribute) and isinstance(base.value, ast.Name) and base.value.id == "__cs__":
            kind_map = {
                "Structure": "struct",
                "Union": "union",
                "Enum": "enum",
                "Flag": "flag",
            }
            if base.attr in kind_map:
                return kind_map[base.attr], base.attr
    return "unknown", ast.unparse(node.bases[0]) if node.bases else None


def _parse_stub_class(node: ast.ClassDef) -> StubClass:
    kind, base = _stub_class_kind(node)
    stub_class = StubClass(name=node.name, kind=kind, base=base, line=node.lineno)

    for body_node in node.body:
        if isinstance(body_node, ast.AnnAssign) and isinstance(body_node.target, ast.Name):
            if isinstance(body_node.annotation, ast.Name) and body_node.annotation.id == "TypeAlias":
                continue
            if body_node.annotation is not None:
                stub_class.fields.append(
                    StubField(
                        name=body_node.target.id,
                        ref=_parse_ref(body_node.annotation),
                        line=body_node.lineno,
                    )
                )
        elif isinstance(body_node, ast.Assign):
            for target in body_node.targets:
                if (
                    isinstance(target, ast.Name)
                    and isinstance(body_node.value, ast.Constant)
                    and body_node.value.value is Ellipsis
                ):
                    stub_class.enum_members.append(target.id)
        elif isinstance(body_node, ast.ClassDef):
            stub_class.nested.append(_parse_stub_class(body_node))

    return stub_class


def parse_description(path: Path | str) -> DescriptionModel:
    """Parse a generated ``.pyi`` description as data (no code execution)."""
    description_path = Path(path)
    raw_bytes = description_path.read_bytes()
    text = raw_bytes.decode("utf-8")
    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    try:
        tree = ast.parse(text, filename=str(description_path))
    except SyntaxError as exc:
        return DescriptionModel(
            path=description_path,
            sha256=sha256,
            text=text,
            container_names=[],
            instance_alias=None,
            aliases={},
            classes={},
            class_order=[],
            parse_error=f"{exc.msg} (line {exc.lineno})",
        )

    container_names: list[str] = []
    aliases: dict[str, StubAlias] = {}
    classes: dict[str, StubClass] = {}
    class_order: list[str] = []
    instance_alias: str | None = None

    def add_class(stub_class: StubClass) -> None:
        if stub_class.name not in classes:
            classes[stub_class.name] = stub_class
            class_order.append(stub_class.name)
        for nested in stub_class.nested:
            add_class(nested)

    module_classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]

    for node in module_classes:
        is_container = any(
            isinstance(base, ast.Attribute)
            and base.attr == "cstruct"
            and isinstance(base.value, ast.Name)
            and base.value.id == "__cs__"
            for base in node.bases
        )
        if is_container:
            container_names.append(node.name)
            for body_node in node.body:
                if (
                    isinstance(body_node, ast.AnnAssign)
                    and isinstance(body_node.target, ast.Name)
                    and isinstance(body_node.annotation, ast.Name)
                    and body_node.annotation.id == "TypeAlias"
                    and body_node.value is not None
                ):
                    aliases[body_node.target.id] = StubAlias(
                        name=body_node.target.id,
                        target=_parse_ref(body_node.value),
                        line=body_node.lineno,
                    )
                elif isinstance(body_node, ast.ClassDef):
                    add_class(_parse_stub_class(body_node))
                elif isinstance(body_node, ast.Assign):
                    # Module-level `instance: TypeAlias = _container` is an AnnAssign in pyi
                    # output; plain assigns here are not expected from stubgen.
                    pass

    # The trailing `cs: TypeAlias = _cs` module alias lives at module scope (not in the
    # container class). Recover the generator instance attribute name for text replay.
    for node in tree.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and isinstance(node.annotation, ast.Name)
            and node.annotation.id == "TypeAlias"
            and isinstance(node.value, ast.Name)
            and node.value.id in container_names
        ):
            instance_alias = node.target.id
            break

    if not container_names:
        # Allow hand-written descriptions that only contain top-level type classes.
        for node in module_classes:
            add_class(_parse_stub_class(node))

    return DescriptionModel(
        path=description_path,
        sha256=sha256,
        text=text,
        container_names=container_names,
        instance_alias=instance_alias,
        aliases=aliases,
        classes=classes,
        class_order=class_order,
    )


def normalize_stub_terminal(ref: StubRef, container_names: list[str]) -> tuple[list[str], str, str]:
    """Return ``(wrapper_kinds, module_bucket, terminal_name)`` for a field hint."""
    wrappers: list[str] = []
    current = ref
    while current.wrapper in ("Array", "Pointer") and current.args:
        wrappers.append(current.wrapper.lower())
        current = current.args[0]

    if current.module == "__cs__":
        bucket = "library"
        terminal = current.name
    elif current.module in container_names or current.module is None:
        bucket = "local"
        terminal = current.name
    else:
        bucket = "other"
        terminal = f"{current.module}.{current.name}"
    return wrappers, bucket, terminal


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    outer: str | None = None
    type_name: str | None = None
    field: str | None = None
    expected: Any = None
    actual: Any = None
    source: SourceRef | None = None
    impact_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class AuditReport:
    command: str
    verdict: str
    description: dict[str, Any] | None
    approved: dict[str, Any]
    outers: list[str]
    graph: dict[str, Any]
    findings: list[Finding]
    text_check: dict[str, Any] | None = None
    format_version: int = REPORT_FORMAT_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "format_version": self.format_version,
            "command": self.command,
            "verdict": self.verdict,
            "outers": self.outers,
            "description": self.description,
            "approved": self.approved,
            "graph": self.graph.to_dict() if isinstance(self.graph, TypeGraph) else self.graph,
            "findings": [finding.to_dict() for finding in self.findings],
            "text_check": self.text_check,
        }


def _finding_for_type_source(catalog: ApprovedCatalog, type_name: str | None) -> SourceRef | None:
    if type_name is None:
        return None
    return catalog.source_index.get(type_name)


def compare_description(
    description: DescriptionModel,
    catalog: ApprovedCatalog,
    outers: list[str],
    *,
    text_check: bool = True,
) -> AuditReport:
    graph = build_type_graph(catalog, outers)
    findings: list[Finding] = []
    cs = catalog.cs

    effective_outers = list(outers)
    if not effective_outers:
        effective_outers = [
            name for name in description.class_order if description.classes[name].kind in ("struct", "union")
        ]
        # Prefer top-level classes that nothing else references as a field type.
        referenced = {
            terminal
            for cls in description.classes.values()
            for field in cls.fields
            for terminal in [normalize_stub_terminal(field.ref, description.container_names)[2]]
        }
        roots = [name for name in effective_outers if name not in referenced]
        if roots:
            effective_outers = roots

    for outer in effective_outers:
        if outer not in cs.types:
            findings.append(
                Finding(
                    severity=SEVERITY_MISSING,
                    code="outer-not-approved",
                    message=f"最外层结构 {outer!r} 不存在于批准定义中",
                    outer=outer,
                    type_name=outer,
                )
            )
            continue
        outer_object = cs.types[outer]
        if not issubclass(outer_object, Structure):
            findings.append(
                Finding(
                    severity=SEVERITY_ERROR,
                    code="outer-not-structure",
                    message=f"最外层 {outer!r} 在批准定义中不是结构/联合类型",
                    outer=outer,
                    type_name=outer,
                )
            )
        if outer not in description.classes:
            findings.append(
                Finding(
                    severity=SEVERITY_MISSING,
                    code="outer-not-in-description",
                    message=f"随包类型说明中找不到最外层结构 {outer!r}",
                    outer=outer,
                    type_name=outer,
                    source=catalog.source_index.get(outer),
                )
            )

    # Compare every shared named type so indirect layout drift is never hidden by the outer name.
    approved_user_types = {
        name: type_object
        for name, type_object in cs.types.items()
        if name not in catalog.builtin_names
        and getattr(type_object, "__name__", name) == name
        and classify_type(type_object) in ("struct", "union", "enum", "flag")
    }

    for type_name, type_object in sorted(approved_user_types.items()):
        stub_class = description.classes.get(type_name)
        source = catalog.source_index.get(type_name)
        if stub_class is None:
            findings.append(
                Finding(
                    severity=SEVERITY_MISSING,
                    code="type-missing-in-description",
                    message=f"批准定义中的 {classify_type(type_object)} {type_name!r} 未出现在随包说明中",
                    type_name=type_name,
                    source=source,
                )
            )
            continue

        kind = classify_type(type_object)
        if kind in ("struct", "union"):
            _compare_structure_fields(
                type_name,
                stub_class,
                type_object,
                catalog,
                graph,
                findings,
                effective_outers,
                description.container_names,
            )
        elif kind in ("enum", "flag"):
            approved_members = list(type_object.__members__)
            if stub_class.enum_members != approved_members:
                findings.append(
                    Finding(
                        severity=SEVERITY_MISMATCH,
                        code="enum-members-changed",
                        message=(
                            f"{kind} {type_name} 的成员与批准定义不一致: "
                            f"说明 {stub_class.enum_members} vs 批准 {approved_members}"
                        ),
                        type_name=type_name,
                        expected=approved_members,
                        actual=stub_class.enum_members,
                        source=source,
                        impact_path=_impact_for(graph, type_name, effective_outers),
                    )
                )

    # Types disclosed by the description but absent from the approved definitions.
    for class_name in description.class_order:
        if class_name in catalog.builtin_names:
            continue
        if class_name not in cs.types:
            findings.append(
                Finding(
                    severity=SEVERITY_MISMATCH,
                    code="type-extra-in-description",
                    message=f"随包说明包含批准定义中不存在的类型 {class_name!r}",
                    type_name=class_name,
                    actual=description.classes[class_name].kind,
                )
            )

    # Alias declarations.
    for alias_name, stub_alias in sorted(description.aliases.items()):
        wrappers, _bucket, stub_target = normalize_stub_terminal(stub_alias.target, description.container_names)
        approved_target = catalog.alias_targets.get(alias_name)
        if approved_target is None:
            if alias_name in catalog.builtin_names:
                continue
            findings.append(
                Finding(
                    severity=SEVERITY_MISMATCH,
                    code="alias-not-approved",
                    message=f"说明中的别名 {alias_name!r} 在批准定义中不存在",
                    type_name=alias_name,
                    actual=stub_target,
                    source=catalog.source_index.get(alias_name),
                )
            )
            continue
        if wrappers:
            stub_target = f"{'_'.join(wrappers)}:{stub_target}"
        if stub_target != approved_target:
            findings.append(
                Finding(
                    severity=SEVERITY_MISMATCH,
                    code="alias-target-changed",
                    message=(
                        f"别名 {alias_name!r} 的真实目标不一致: "
                        f"说明指向 {stub_target!r},批准定义指向 {approved_target!r}"
                    ),
                    type_name=alias_name,
                    expected=approved_target,
                    actual=stub_target,
                    source=catalog.source_index.get(alias_name),
                    impact_path=_impact_for(graph, approved_target, effective_outers),
                )
            )

    # Approved aliases that the description failed to disclose.
    for alias_name, target_name in sorted(catalog.alias_targets.items()):
        if alias_name not in description.aliases:
            findings.append(
                Finding(
                    severity=SEVERITY_MISSING,
                    code="alias-missing-in-description",
                    message=f"批准别名 {alias_name!r} -> {target_name} 未出现在随包说明中",
                    type_name=alias_name,
                    expected=target_name,
                    source=catalog.source_index.get(alias_name),
                )
            )

    text_check_result: dict[str, Any] | None = None
    if text_check and description.container_names:
        text_check_result = _check_generated_text(description, catalog)
        if text_check_result["identical"] is False:
            findings.append(
                Finding(
                    severity=SEVERITY_MISMATCH,
                    code="generated-text-differs",
                    message=(
                        "使用保留的 stubgen 生成入口按批准类型对象重生成的说明与随包文本不一致(详见 text_check.diff)"
                    ),
                    actual=text_check_result.get("diff_stat"),
                )
            )

    has_blocking_finding = any(
        finding.severity in (SEVERITY_MISMATCH, SEVERITY_MISSING, SEVERITY_ERROR) for finding in findings
    )
    verdict = MATCH if not has_blocking_finding else MISMATCH

    return AuditReport(
        command="verify",
        verdict=verdict,
        description=description.to_dict(),
        approved=catalog.to_dict(),
        outers=effective_outers,
        graph=graph.to_dict(),
        findings=findings,
        text_check=text_check_result,
    )


def _impact_for(graph: TypeGraph, changed_type: str, outers: list[str]) -> str | None:
    paths: list[str] = []
    for outer in outers:
        paths.extend(impact_paths(graph, changed_type, outer))
    return paths[0] if paths else None


def _compare_structure_fields(
    type_name: str,
    stub_class: StubClass,
    approved_object: type[Structure],
    catalog: ApprovedCatalog,
    graph: TypeGraph,
    findings: list[Finding],
    outers: list[str],
    container_names: list[str],
) -> None:
    approved_fields = list(approved_object.__members__.items())
    stub_fields = stub_class.fields
    source = catalog.source_index.get(type_name)

    if len(stub_fields) != len(approved_fields):
        findings.append(
            Finding(
                severity=SEVERITY_MISMATCH,
                code="field-count-changed",
                message=(
                    f"结构 {type_name} 字段数量变化: 随包说明 {len(stub_fields)} 个,"
                    f"批准定义 {len(approved_fields)} 个(真实布局已变)"
                ),
                type_name=type_name,
                expected=[name for name, _ in approved_fields],
                actual=[field.name for field in stub_fields],
                source=source,
                impact_path=_impact_for(graph, type_name, outers),
            )
        )

    for index, stub_field in enumerate(stub_fields):
        if index >= len(approved_fields):
            findings.append(
                Finding(
                    severity=SEVERITY_MISMATCH,
                    code="field-added-in-description",
                    message=f"结构 {type_name} 多出字段 {stub_field.name!r}(批准定义中无此字段)",
                    type_name=type_name,
                    field=stub_field.name,
                    actual=stub_field.ref.raw,
                    source=source,
                    impact_path=_impact_for(graph, type_name, outers),
                )
            )
            continue

        approved_name, approved_field = approved_fields[index]
        if stub_field.name != approved_name:
            findings.append(
                Finding(
                    severity=SEVERITY_MISMATCH,
                    code="field-name-changed",
                    message=(
                        f"结构 {type_name} 第 {index + 1} 个字段名不一致: "
                        f"说明 {stub_field.name!r} vs 批准 {approved_name!r}"
                    ),
                    type_name=type_name,
                    field=stub_field.name,
                    expected=approved_name,
                    actual=stub_field.name,
                    source=source,
                    impact_path=_impact_for(graph, type_name, outers),
                )
            )

        _compare_field_type(
            type_name,
            stub_field,
            approved_field,
            catalog,
            graph,
            findings,
            outers,
            container_names,
        )

    for index in range(len(stub_fields), len(approved_fields)):
        approved_name, approved_field = approved_fields[index]
        findings.append(
            Finding(
                severity=SEVERITY_MISMATCH,
                code="field-missing-in-description",
                message=f"结构 {type_name} 缺少批准字段 {approved_name!r} ({canonical_signature(approved_field.type)})",
                type_name=type_name,
                field=approved_name,
                expected=canonical_signature(approved_field.type),
                source=find_field_source(catalog, type_name, approved_name),
                impact_path=_impact_for(graph, type_name, outers),
            )
        )


def _compare_field_type(
    owner: str,
    stub_field: StubField,
    approved_field: Any,
    catalog: ApprovedCatalog,
    graph: TypeGraph,
    findings: list[Finding],
    outers: list[str],
    container_names: list[str],
) -> None:
    stub_wrappers, _bucket, stub_terminal = normalize_stub_terminal(stub_field.ref, container_names)
    approved_wrappers, terminal = _unwrap_field_type(approved_field.type)
    approved_terminal = getattr(terminal, "__name__", type(terminal).__name__)
    terminal_kind = classify_type(terminal)

    # Normalize the char-array projection that stubgen renders as the library Charray type.
    if terminal_kind in ("chararray", "wchararray"):
        approved_terminal = "CharArray" if terminal_kind == "chararray" else "WcharArray"
        approved_wrappers = []

    if stub_wrappers != approved_wrappers:
        findings.append(
            Finding(
                severity=SEVERITY_MISMATCH,
                code="field-shape-changed",
                message=(
                    f"字段 {owner}.{stub_field.name} 的数组/指针形状不一致: "
                    f"说明 {stub_wrappers or 'scalar'} vs 批准 {approved_wrappers or 'scalar'}"
                ),
                type_name=owner,
                field=stub_field.name,
                expected=approved_wrappers,
                actual=stub_wrappers,
                source=find_field_source(catalog, owner, stub_field.name),
                impact_path=_impact_for(graph, owner, outers),
            )
        )

    if stub_terminal != approved_terminal:
        findings.append(
            Finding(
                severity=SEVERITY_MISMATCH,
                code="field-type-changed",
                message=(
                    f"字段 {owner}.{stub_field.name} 的真实类型布局不一致: "
                    f"随包说明 {stub_field.ref.raw}(终结类型 {stub_terminal})"
                    f" vs 批准定义 {canonical_signature(approved_field.type)}(终结类型 {approved_terminal})"
                ),
                type_name=owner,
                field=stub_field.name,
                expected=canonical_signature(approved_field.type),
                actual=stub_field.ref.raw,
                source=find_field_source(catalog, owner, stub_field.name),
                impact_path=_impact_for(graph, owner, outers),
            )
        )


def _check_generated_text(description: DescriptionModel, catalog: ApprovedCatalog) -> dict[str, Any]:
    """Replay the preserved stubgen entry core against the approved type objects."""
    container_name = description.container_names[0]
    try:
        generated_class = stubgen.generate_cstruct_stub(catalog.cs, module_prefix="__cs__.", cls_name=container_name)
    except Exception as exc:
        return {"checked": False, "error": f"{type(exc).__name__}: {exc}"}

    instance_name = description.instance_alias or "cs"
    header = [
        "# Generated by cstruct-stubgen",
        "from typing import BinaryIO, Literal, TypeAlias, overload",
        "",
        "import dissect.cstruct as __cs__",
    ]
    instance_comment = (
        f"# Technically `{instance_name}` is an instance of `{container_name}`, but then we can't use it in type hints"
    )
    body = [
        generated_class,
        "",
        instance_comment,
        f"{instance_name}: TypeAlias = {container_name}",
        "",
    ]
    expected_text = "\n".join([*header, "", "\n".join(body)])

    actual_lines = description.text.splitlines()
    expected_lines = expected_text.splitlines()
    diff = list(
        difflib.unified_diff(
            expected_lines,
            actual_lines,
            fromfile="approved-regenerated.pyi",
            tofile=description.path.name,
            lineterm="",
        )
    )
    return {
        "checked": True,
        "generator": "dissect.cstruct.tools.stubgen.generate_cstruct_stub",
        "container": container_name,
        "identical": expected_text == description.text,
        "diff": "\n".join(diff[:200]),
        "diff_lines": len(diff),
        "diff_stat": f"{len(diff)} diff lines",
    }


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------


def run_verify(
    description: Path | str,
    approved: Path | str,
    outers: list[str] | None = None,
    *,
    text_check: bool = True,
) -> AuditReport:
    description_model = parse_description(description)
    if description_model.parse_error:
        raise AuditError(f"类型说明解析失败 {description}: {description_model.parse_error}")
    catalog = load_catalog(approved)

    return compare_description(
        description_model,
        catalog,
        list(outers or []),
        text_check=text_check,
    )


def run_inspect(approved: Path | str, outers: list[str] | None = None) -> AuditReport:
    catalog = load_catalog(approved)
    effective_outers = list(outers or [])
    if not effective_outers:
        effective_outers = [
            name
            for name, type_object in catalog.cs.types.items()
            if name not in catalog.builtin_names
            and getattr(type_object, "__name__", name) == name
            and classify_type(type_object) in ("struct", "union")
        ]
    graph = build_type_graph(catalog, effective_outers)
    return AuditReport(
        command="inspect",
        verdict=INSPECT,
        description=None,
        approved=catalog.to_dict(),
        outers=effective_outers,
        graph=graph.to_dict(),
        findings=[],
        text_check=None,
    )


# ---------------------------------------------------------------------------
# Human-readable offline report
# ---------------------------------------------------------------------------


def _short_hash(value: str | None, length: int = 12) -> str:
    return value[:length] if value else "-"


def render_text(report: AuditReport) -> str:
    lines: list[str] = []
    push = lines.append

    push("=" * 78)
    push(f"设备类型说明离线核对报告  cstruct-audit (format v{report.format_version})")
    push("=" * 78)

    verdict_label = {
        MATCH: "MATCH —— 随包类型说明与批准定义对应",
        MISMATCH: "MISMATCH —— 类型说明与批准定义不一致,需安全审核处置",
        INSPECT: "INSPECT —— 批准定义本地类型对象与引用图",
        ERROR: "ERROR —— 核对无法完成",
    }.get(report.verdict, report.verdict)
    push(f"核对结论: {verdict_label}")
    push("")

    if report.description:
        desc = report.description
        push("[说明文件 / 部署包带的类型说明]")
        push(f"  路径          : {desc['path']}")
        push(f"  SHA-256       : {desc['sha256']}")
        push(f"  生成容器类    : {', '.join(desc['container_names']) or '(未识别)'}")
        push(f"  别名声明数    : {len(desc['aliases'])}")
        push(f"  类型类数      : {len(desc['classes'])}")
        push("")

    approved = report.approved
    push("[批准设备定义 / 原定义文本]")
    push(f"  目录          : {approved['root']}")
    push(f"  目录内容指纹  : {approved['content_fingerprint']}")
    push(f"  加载顺序      : {' -> '.join(approved['load_order'])}")
    for definition_file in approved["files"]:
        decl_summary = ", ".join(
            f"{d['kind']} {d['name']}@L{d['line']}" for d in definition_file["declarations"] if d["name"]
        )
        push(f"  - {definition_file['logical_path']}  sha256:{_short_hash(definition_file['sha256'], 16)}")
        if decl_summary:
            push(f"      声明: {decl_summary}")
    for conflict in approved.get("conflicts", []):
        push(f"  ! 归属冲突: {conflict}")
    push("")

    push("[核对摘要]")
    push(f"  核对外层结构  : {', '.join(report.outers) or '(自动选择)'}")
    push(f"  传递布局摘要  : {report.graph['layout_digest']}")
    push(f"  闭包类型数    : {len(report.graph['types'])}")
    push(f"  引用边数      : {len(report.graph['edges'])}")
    push(f"  发现问题数    : {len(report.findings)}")
    push("")

    if approved.get("aliases"):
        push("[别名与真实目标 / 实际引用]")
        for alias in approved["aliases"]:
            source = alias["source"] or {}
            location = f"{source.get('file')}:{source.get('line')}" if source else "?"
            push(f"  {alias['name']:<24} -> {alias['target']:<20} (定义于 {location})")
        for alias_name, usages in approved.get("alias_usages", {}).items():
            for usage in usages:
                field_text = f" 字段 {usage['field']}" if usage.get("field") else ""
                push(f"  别名使用 {alias_name:<20} @ {usage['file']}:{usage['line']}{field_text} | {usage['context']}")
        push("")

    if report.graph["types"]:
        push("[实际引用图 / 从外层结构出发的传递依赖]")
        lines.extend(_render_reference_tree(report.graph, report.outers))
        push("")

    if report.findings:
        push("[核对发现 / 可定位到具体定义]")
        for index, finding in enumerate(report.findings, 1):
            source = finding.source.to_dict() if finding.source else {}
            location = f"{source.get('file')}:{source.get('line')}" if source else "-"
            push(f"  {index}. [{finding.severity.upper()}] {finding.code}")
            push(f"     {finding.message}")
            push(f"     归属定义: {location}")
            if finding.impact_path:
                push(f"     影响链  : {finding.impact_path}")
            if finding.expected is not None or finding.actual is not None:
                push(f"     批准应为: {_format_value(finding.expected)}")
                push(f"     说明实际: {_format_value(finding.actual)}")
        push("")

    if report.text_check:
        check = report.text_check
        push("[现有生成入口一致性]")
        if not check.get("checked"):
            push(f"  文本重放跳过: {check.get('error')}")
        else:
            push(f"  生成核心    : {check['generator']}")
            push(f"  容器类      : {check['container']}")
            text_status = "完全一致" if check["identical"] else f"不一致 ({check.get('diff_stat')})"
            push(f"  与随包 .pyi : {text_status}")
            if not check["identical"] and check.get("diff"):
                push("  --- unified diff (批准重生成 vs 随包说明) ---")
                for diff_line in check["diff"].splitlines():
                    push(f"    {diff_line}")
        push("")

    push("提示: JSON 完整证据可用 `cstruct-audit verify ... --format json` 导出;")
    push("      本工具只解析 .pyi(AST) 与 .cs(cstruct 类型对象),不导入或执行部署包代码.")
    push("=" * 78)
    return "\n".join(lines)


def _format_value(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def _render_reference_tree(graph: dict[str, Any], outers: list[str]) -> list[str]:
    type_by_name = {info["name"]: info for info in graph["types"]}
    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in graph["edges"]:
        adjacency.setdefault(edge["owner"], []).append(edge)

    rendered: list[str] = []
    shown_roots = [outer for outer in outers if outer in type_by_name] or list(type_by_name)[:1]

    def render_node(name: str, prefix: str, is_last: bool, visited: set[str]) -> None:
        info = type_by_name.get(name)
        connector = "└─ " if is_last else "├─ "
        source = info["source"] if info else None
        location = f" ({source['file']}:{source['line']})" if source and source.get("file") else ""
        alias_text = f"  别名: {', '.join(info['aliases'])}" if info and info.get("aliases") else ""
        rendered.append(f"{prefix}{connector}{name} [{info['kind'] if info else '?'}]{location}{alias_text}")

        child_prefix = prefix + ("   " if is_last else "│  ")
        if name in visited:
            rendered.append(f"{child_prefix}└─ <递归引用,已展开>")
            return
        visited = {*visited, name}

        field_lines = [
            f"{field_info['name']}: {field_info['signature']}"
            f"{' : ' + str(field_info['bits']) if field_info.get('bits') is not None else ''}"
            for field_info in (info["fields"] if info else [])
        ]
        rendered.extend(f"{child_prefix}· {field_text}" for field_text in field_lines)

        child_edges = adjacency.get(name, [])
        for index, edge in enumerate(child_edges):
            render_node(edge["target"], child_prefix, index == len(child_edges) - 1, visited)

    for root_index, root in enumerate(shown_roots):
        render_node(root, "", root_index == len(shown_roots) - 1, set())
    return rendered


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cstruct-audit",
        description="离线核对 cstruct-stubgen 生成的类型说明(.pyi)与批准的设备定义(.cs)是否对应",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    verify_parser = subparsers.add_parser("verify", help="核对一份部署包带的类型说明")
    verify_parser.add_argument("description", type=Path, help="随包类型说明文件 (*.pyi,由 cstruct-stubgen 生成)")
    verify_parser.add_argument("--approved", type=Path, required=True, help="批准的设备定义目录 (*.cs 树,可整体移动)")
    verify_parser.add_argument("--outer", action="append", default=[], help="同名最外层结构名,可重复;缺省自动选择")
    verify_parser.add_argument("--format", choices=["text", "json"], default="text", help="输出格式")
    verify_parser.add_argument("--output", type=Path, help="把报告同时写入该文件")
    verify_parser.add_argument("--no-text-check", action="store_true", help="跳过用 stubgen 核心重生成文本的一致性检查")

    inspect_parser = subparsers.add_parser("inspect", help="输出批准定义的本地类型对象,引用图与布局摘要")
    inspect_parser.add_argument("--approved", type=Path, required=True, help="批准的设备定义目录 (*.cs 树)")
    inspect_parser.add_argument("--outer", action="append", default=[], help="要展开的最外层结构名,可重复")
    inspect_parser.add_argument("--format", choices=["text", "json"], default="text", help="输出格式")
    inspect_parser.add_argument("--output", type=Path, help="把报告同时写入该文件")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "verify":
            report = run_verify(
                args.description,
                args.approved,
                outers=args.outer or None,
                text_check=not args.no_text_check,
            )
        else:
            report = run_inspect(args.approved, outers=args.outer or None)
    except AuditError as exc:
        print(f"cstruct-audit: 错误: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        rendered = json.dumps(report.to_dict(), ensure_ascii=False, indent=2)
    else:
        rendered = render_text(report)

    if args.output is not None:
        args.output.write_text(rendered + ("\n" if args.format == "text" else ""), encoding="utf-8")
    print(rendered)

    if report.command == "verify":
        return 0 if report.verdict == MATCH else 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
