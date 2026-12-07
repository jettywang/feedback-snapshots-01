"""Read-only audit for defined-name scope in an XLSX/XLSM package.

For every (name, sheet) review target the audit answers:

    Which <definedName> governs ``name`` when the review runs with
    ``sheet`` as the active worksheet?

Two independent facts decide the answer:

* ``localSheetId`` is a zero-based index into the workbook's <sheets> list.
  Its target is the sheet at that position, and a local name wins over a
  global name of the same spelling.
* The range text says which cells the name refers to. It is not proof of
  the scope; a local name may legitimately point at another sheet.

The audit rebuilds the position map from workbook.xml, verifies the
relationship, content-type and part for each sheet, and reports structural
defects separately from policy checks such as "scope sheet must equal the
range sheet".
"""
from __future__ import annotations

import argparse
import posixpath
import re
import sys
import zipfile
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple
from xml.etree import ElementTree

NS_MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
NS_REL = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
NS_PKG_REL = "{http://schemas.openxmlformats.org/package/2006/relationships}"

WORKBOOK_PART = "xl/workbook.xml"
WORKBOOK_RELS_PART = "xl/_rels/workbook.xml.rels"
CONTENT_TYPES_PART = "[Content_Types].xml"

SHEET_REL_TYPES = ("worksheet", "chartsheet")
INTERNAL_PREFIX = "_xlnm."
MAX_PART_BYTES = 20 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200
MAX_PART_COUNT = 10000

# A range prefix is either a quoted sheet name or an unquoted one. Quoted
# names may contain '!' and escape a literal apostrophe as ''.
RANGE_PREFIX = re.compile(r"^(?:'((?:[^']|'')*)'|([^!]*))!")


class AuditError(Exception):
    pass


@dataclass
class Sheet:
    name: str
    position: int
    sheet_id: str
    rel_id: str
    part: str
    state: str = "visible"


@dataclass
class NameEntry:
    name: str
    local_sheet_id: Optional[int]
    text: str
    hidden: bool = False


@dataclass
class Alignment:
    probe_name: str
    probe_sheet: str
    entry: NameEntry
    range_sheet: Optional[str]


@dataclass
class AuditResult:
    sheets: List[Sheet] = field(default_factory=list)
    names: List[NameEntry] = field(default_factory=list)
    problems: List[str] = field(default_factory=list)
    alignment: List[Alignment] = field(default_factory=list)
    probes: List[Tuple[str, str]] = field(default_factory=list)

    def sheet_by_name(self, name: str) -> Optional[Sheet]:
        for sheet in self.sheets:
            if sheet.name == name:
                return sheet
        return None

    def resolve(self, name: str, sheet_name: str) -> Optional[NameEntry]:
        """Local definition wins over global; otherwise global is the fallback."""
        sheet = self.sheet_by_name(sheet_name)
        if sheet is None:
            raise KeyError(f"unknown sheet: {sheet_name}")
        wanted = name.casefold()
        for entry in self.names:
            local = entry.local_sheet_id == sheet.position
            if entry.name.casefold() == wanted and local:
                return entry
        for entry in self.names:
            if entry.name.casefold() == wanted and entry.local_sheet_id is None:
                return entry
        return None


def _read_member(zf: zipfile.ZipFile, part: str) -> bytes:
    try:
        info = zf.getinfo(part)
    except KeyError as exc:
        raise AuditError(f"missing package part: {part}") from exc
    if info.file_size > MAX_PART_BYTES:
        raise AuditError(
            f"part {part} exceeds {MAX_PART_BYTES} bytes; refusing to parse"
        )
    ratio = info.file_size / info.compress_size if info.compress_size else 0
    if ratio > MAX_COMPRESSION_RATIO:
        raise AuditError(f"part {part} looks like a zip bomb; refusing to parse")
    try:
        data = zf.read(info)
    except RuntimeError as exc:
        raise AuditError(f"cannot read {part}: {exc}") from exc
    # ElementTree in the stdlib expands internal entities. Refuse DTDs
    # outright rather than relying on library-specific mitigation flags.
    if re.search(rb"<!\s*(doctype|entity)", data, re.IGNORECASE):
        raise AuditError(f"part {part} contains a DTD/entity declaration")
    return data


def _parse_xml(data: bytes, part: str) -> ElementTree.Element:
    try:
        return ElementTree.fromstring(data)
    except ElementTree.ParseError as exc:
        raise AuditError(f"invalid XML in {part}: {exc}") from exc


def _parse_rels(zf: zipfile.ZipFile) -> Dict[str, Tuple[str, str]]:
    root = _parse_xml(_read_member(zf, WORKBOOK_RELS_PART), WORKBOOK_RELS_PART)
    rels: Dict[str, Tuple[str, str]] = {}
    for rel in root:
        if rel.tag != NS_PKG_REL + "Relationship":
            continue
        if rel.get("TargetMode") == "External":
            continue
        rel_id = rel.get("Id", "")
        rel_type = rel.get("Type", "")
        target = rel.get("Target", "")
        if not rel_id or not target:
            continue
        rels[rel_id] = (rel_type, target)
    return rels


def _sheet_parts(rels: Dict[str, Tuple[str, str]]) -> Dict[str, str]:
    """Map r:id -> package part path for worksheet/chartsheet relationships."""
    out: Dict[str, str] = {}
    for rel_id, (rel_type, target) in rels.items():
        if rel_type.rsplit("/", 1)[-1] not in SHEET_REL_TYPES:
            continue
        if target.startswith("/"):
            part = posixpath.normpath(target.lstrip("/"))
        else:
            part = posixpath.normpath(posixpath.join("xl", target))
        out[rel_id] = part
    return out


def _part_has_content_type(root: ElementTree.Element, part: str) -> bool:
    """Require an explicit Override for sheet parts.

    A Default ``xml`` mapping would make the part well-formed XML but not a
    spreadsheet worksheet, so the audit is deliberately strict here.
    """
    overrides = {
        el.get("PartName", "").lstrip("/")
        for el in root
        if el.tag.endswith("Override")
    }
    return part in overrides


def range_prefix(text: str) -> Optional[str]:
    """Return the sheet name in a range such as 'Ops West'!$A$1, if any."""
    match = RANGE_PREFIX.match(text.strip())
    if not match:
        return None
    quoted, bare = match.group(1), match.group(2)
    if quoted is not None:
        return quoted.replace("''", "'")
    return bare or None


def audit(path: str, probes: Iterable[Tuple[str, str]] = ()) -> AuditResult:
    result = AuditResult(probes=list(probes))
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise AuditError(f"cannot open zip container: {exc}") from exc

    with zf:
        names = zf.namelist()
        if len(names) > MAX_PART_COUNT:
            raise AuditError("package has too many parts")
        if len(set(names)) != len(names):
            raise AuditError("package contains duplicate part names")
        workbook = _parse_xml(_read_member(zf, WORKBOOK_PART), WORKBOOK_PART)
        rels = _parse_rels(zf)
        targets = _sheet_parts(rels)
        content_types = _parse_xml(
            _read_member(zf, CONTENT_TYPES_PART), CONTENT_TYPES_PART
        )

        sheets_root = workbook.find(NS_MAIN + "sheets")
        if sheets_root is None:
            raise AuditError("workbook.xml has no <sheets> element")

        seen_names: Dict[str, str] = {}
        seen_sheet_ids: Dict[str, str] = {}
        seen_rel_ids: Dict[str, str] = {}
        for position, sheet in enumerate(sheets_root):
            if sheet.tag != NS_MAIN + "sheet":
                continue
            name = sheet.get("name", "")
            rel_id = sheet.get(NS_REL + "id", "")
            sheet_id = sheet.get("sheetId", "")
            rel = rels.get(rel_id)
            rel_kind = rel[0].rsplit("/", 1)[-1] if rel else ""
            folded = name.casefold()
            if folded in seen_names:
                result.problems.append(
                    f"sheet name {name!r} duplicates {seen_names[folded]!r} "
                    "(sheet names are case-insensitive)"
                )
            else:
                seen_names[folded] = name
            if sheet_id in seen_sheet_ids:
                result.problems.append(
                    f"sheet {name!r}: sheetId={sheet_id!r} duplicates "
                    f"{seen_sheet_ids[sheet_id]!r}"
                )
            else:
                seen_sheet_ids[sheet_id] = name
            if rel_id in seen_rel_ids:
                result.problems.append(
                    f"sheet {name!r}: r:id={rel_id!r} duplicates "
                    f"{seen_rel_ids[rel_id]!r}"
                )
            else:
                seen_rel_ids[rel_id] = name
            part = targets.get(rel_id)
            if part is None:
                result.problems.append(
                    f"sheet {name!r}: r:id {rel_id!r} has no worksheet/chartsheet "
                    "relationship"
                )
                part = "<unresolved>"
            elif part not in zf.namelist():
                result.problems.append(f"sheet {name!r}: target part {part} is missing")
            else:
                if not part.startswith("xl/"):
                    result.problems.append(
                        f"sheet {name!r}: target part {part} escapes xl/"
                    )
                expected_dir = (
                    "xl/worksheets/"
                    if rel_kind == "worksheet"
                    else "xl/chartsheets/"
                )
                if not part.startswith(expected_dir):
                    result.problems.append(
                        f"sheet {name!r}: {rel_kind} relationship targets {part}, "
                        f"expected under {expected_dir}"
                    )
                if not _part_has_content_type(content_types, part):
                    result.problems.append(
                        f"sheet {name!r}: target part {part} has no "
                        "content-type override"
                    )
            result.sheets.append(
                Sheet(
                    name=name,
                    position=position,
                    sheet_id=sheet.get("sheetId", ""),
                    rel_id=rel_id,
                    part=part,
                    state=sheet.get("state", "visible"),
                )
            )

        names_root = workbook.find(NS_MAIN + "definedNames")
        if names_root is not None:
            seen: Dict[Tuple[str, Optional[int]], NameEntry] = {}
            for node in names_root:
                raw_local = node.get("localSheetId")
                try:
                    local: Optional[int] = None if raw_local is None else int(raw_local)
                except ValueError:
                    result.problems.append(
                        f"defined name {node.get('name')!r}: non-integer localSheetId "
                        f"{raw_local!r}"
                    )
                    local = None
                entry = NameEntry(
                    name=node.get("name", ""),
                    local_sheet_id=local,
                    text=node.text or "",
                    hidden=node.get("hidden") == "1",
                )
                if not entry.name or not entry.text.strip():
                    result.problems.append(
                        f"definedName at position {len(result.names)} has an "
                        "empty name or empty range text"
                    )
                result.names.append(entry)
                key = (entry.name.casefold(), entry.local_sheet_id)
                if key in seen:
                    scope = "global" if local is None else f"localSheetId={local}"
                    result.problems.append(
                        f"duplicate definition for {entry.name!r} ({scope})"
                    )
                else:
                    seen[key] = entry
                if local is not None and not 0 <= local < len(result.sheets):
                    result.problems.append(
                        f"{entry.name!r}: localSheetId={local} is outside "
                        f"0..{len(result.sheets) - 1}"
                    )
                if entry.hidden and not entry.name.startswith(INTERNAL_PREFIX):
                    result.problems.append(
                        f"user name {entry.name!r} is hidden; it resolves but is "
                        "absent from the normal Name Manager view"
                    )

    for name, sheet_name in result.probes:
        if result.sheet_by_name(sheet_name) is None:
            continue
        try:
            entry = result.resolve(name, sheet_name)
        except IndexError:
            # An out-of-range localSheetId was already recorded as a
            # structural problem; skip the probe instead of crashing.
            continue
        if entry is not None:
            result.alignment.append(
                Alignment(name, sheet_name, entry, range_prefix(entry.text))
            )
    return result


def _alignment_violations(result: AuditResult) -> List[str]:
    """Return human-readable scope/range mismatches for resolved probes."""
    violations = []
    for item in result.alignment:
        entry = item.entry
        if entry.local_sheet_id is None or item.range_sheet is None:
            continue
        owner = result.sheets[entry.local_sheet_id]
        if item.range_sheet.casefold() != owner.name.casefold():
            violations.append(
                f"scope sheet is {owner.name!r} but the range names "
                f"{item.range_sheet!r}"
            )
    return violations


def _unanswered_probes(result: AuditResult) -> List[str]:
    unanswered = []
    for name, sheet_name in result.probes:
        if result.sheet_by_name(sheet_name) is None:
            unanswered.append(f"probe {name!r} on {sheet_name!r}: UNKNOWN SHEET")
        elif result.resolve(name, sheet_name) is None:
            unanswered.append(f"probe {name!r} on {sheet_name!r}: NO DEFINITION")
    return unanswered


def _scope_label(entry: NameEntry) -> str:
    if entry.local_sheet_id is None:
        return "global"
    return f"local({entry.local_sheet_id})"


def report(result: AuditResult, require_alignment: bool = False) -> List[str]:
    lines = ["sheets (position -> name / sheetId / r:id / part / state):"]
    for sheet in result.sheets:
        lines.append(
            f"  {sheet.position} -> {sheet.name!r} / sheetId={sheet.sheet_id} "
            f"/ {sheet.rel_id} / {sheet.part} / {sheet.state}"
        )
    lines.append("defined names:")
    for entry in result.names:
        scope = _scope_label(entry)
        hidden = " hidden=1" if entry.hidden else ""
        lines.append(f"  {entry.name!r} [{scope}]{hidden} target={entry.text!r}")

    for item in result.alignment:
        entry = item.entry
        scope = _scope_label(entry)
        lines.append(
            f"probe {item.probe_name!r} on {item.probe_sheet!r}: "
            f"{scope} -> {entry.text!r}"
        )
    violations = _alignment_violations(result)
    for violation in violations:
        lines.append(f"  ALIGNMENT: {violation}")
    lines.extend(_unanswered_probes(result))

    heading = "structural problems:" if result.problems else "structural problems: none"
    lines.append(heading)
    lines.extend("  " + problem for problem in result.problems)
    if violations and require_alignment:
        lines.append(
            f"alignment violations: {len(violations)} (required)"
        )
    return lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workbook")
    parser.add_argument(
        "--probe",
        action="append",
        metavar="NAME:SHEET",
        help="resolve NAME as if SHEET were active; may be repeated",
    )
    parser.add_argument(
        "--require-alignment",
        action="store_true",
        help="fail when a local name's range names a sheet other than its scope",
    )
    args = parser.parse_args(argv)

    probes = []
    for probe in args.probe or []:
        if ":" not in probe:
            parser.error(f"--probe must be NAME:SHEET, got {probe!r}")
        probes.append(tuple(probe.split(":", 1)))

    try:
        result = audit(args.workbook, probes)
    except AuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    lines = report(result, args.require_alignment)
    print("\n".join(lines))

    # A probe that cannot be answered is a hard failure: the review target
    # either does not exist or has no binding at all.
    if result.problems or _unanswered_probes(result):
        return 1
    if args.require_alignment and _alignment_violations(result):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
