"""Case loading for the forensic prototype.

A case bundle is a local directory tree::

    case_data/
      catalog/local-license-index.json   # local symbol catalog (keys/aliases)
      ledger/approvals.json              # old approval records
      equivalence-variants.json          # equivalent surface-form matrix
      snapshots/<snapshot_id>/
        branches.json                    # branch label -> sheet relative path
        expectations.json                # scenario assertions for re-read check
        <branch>/review-sheet.md         # current original text per branch

The review sheets are Markdown documents with a fenced
`````license-expr````` block; every non-blank, non-``#`` line inside the block
is one expression whose exact file span is recorded. Plain ``.txt`` sheets are
also supported: every non-blank, non-comment line is an expression.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .lexbridge import Span

LICENSE_EXPR_FENCE = "license-expr"


def offset_to_line_col(text: str, offset: int) -> tuple[int, int]:
    """Return 1-based ``(line, column)`` for a zero-based character offset."""
    line = text.count("\n", 0, offset) + 1
    last_newline = text.rfind("\n", 0, offset)
    column = offset - last_newline
    return line, column


def line_starts(text: str) -> list[int]:
    """Offsets of the first character of every line (0-based line index)."""
    starts = [0]
    for match in re.finditer(r"\n", text):
        starts.append(match.end())
    return starts


@dataclass
class ExpressionLine:
    branch: str
    relpath: str
    line_no: int  # 1-based line of the expression payload in the file
    text: str  # exact line content without the line terminator
    file_start: int  # inclusive offset of the payload in the file
    file_end: int  # inclusive offset of the payload in the file

    @property
    def expression_span(self) -> Span:
        return Span(self.file_start, self.file_end)


@dataclass
class BranchDocument:
    branch: str
    relpath: str  # relative to the case root
    path: Path
    text: str
    sha256: str
    expression_lines: list[ExpressionLine] = field(default_factory=list)

    def location_of(self, offset: int) -> dict[str, Any]:
        line, column = offset_to_line_col(self.text, offset)
        return {
            "file": self.relpath,
            "line": line,
            "column": column,
            "offset_start": offset,
        }


@dataclass
class Snapshot:
    snapshot_id: str
    root: Path
    manifest: dict[str, Any]
    branches: dict[str, BranchDocument]


class CaseBundle:
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.catalog_path = self.root / "catalog" / "local-license-index.json"
        self.ledger_path = self.root / "ledger" / "approvals.json"
        self.variants_path = self.root / "equivalence-variants.json"

    # -- snapshots ---------------------------------------------------------

    def load_snapshot(self, snapshot_id: str) -> Snapshot:
        snap_root = self.root / "snapshots" / snapshot_id
        manifest_path = snap_root / "branches.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        documents: dict[str, BranchDocument] = {}
        for branch, relpath in manifest["branches"].items():
            path = snap_root / relpath
            text = path.read_text(encoding="utf-8")
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            doc = BranchDocument(
                branch=branch,
                relpath=str(Path("snapshots") / snapshot_id / relpath),
                path=path,
                text=text,
                sha256=digest,
            )
            doc.expression_lines = self._extract_expression_lines(doc)
            documents[branch] = doc
        return Snapshot(
            snapshot_id=snapshot_id,
            root=snap_root,
            manifest=manifest,
            branches=documents,
        )

    def expectations(self, snapshot_id: str) -> dict[str, Any]:
        path = self.root / "snapshots" / snapshot_id / "expectations.json"
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def equivalence_matrix(self) -> dict[str, Any]:
        return json.loads(self.variants_path.read_text(encoding="utf-8"))

    def ledger(self) -> dict[str, Any]:
        return json.loads(self.ledger_path.read_text(encoding="utf-8"))

    def ledger_text(self) -> str:
        return self.ledger_path.read_text(encoding="utf-8")

    # -- extraction --------------------------------------------------------

    def _extract_expression_lines(self, doc: BranchDocument) -> list[ExpressionLine]:
        text = doc.text
        starts = line_starts(text)
        is_markdown = doc.path.suffix.lower() in {".md", ".markdown"}
        lines: list[ExpressionLine] = []

        def add_line(line_index: int, payload: str) -> None:
            if not payload.strip() or payload.strip().startswith("#"):
                return
            file_start = starts[line_index]
            file_end = file_start + len(payload) - 1
            lines.append(
                ExpressionLine(
                    branch=doc.branch,
                    relpath=doc.relpath,
                    line_no=line_index + 1,
                    text=payload,
                    file_start=file_start,
                    file_end=file_end,
                )
            )

        if not is_markdown:
            for index, raw in enumerate(text.splitlines()):
                add_line(index, raw.rstrip("\r"))
            return lines

        in_fence = False
        fence_is_expr = False
        for index, raw_line in enumerate(text.splitlines()):
            line = raw_line.rstrip("\r")
            fence = re.match(r"^\s*```([A-Za-z0-9_-]*)\s*$", line)
            if fence:
                info = fence.group(1)
                if not in_fence:
                    in_fence = True
                    fence_is_expr = info == LICENSE_EXPR_FENCE
                    continue
                # closing fence
                in_fence = False
                fence_is_expr = False
                continue
            if in_fence and fence_is_expr:
                add_line(index, line)
        return lines

    # -- ledger record localization ---------------------------------------

    def locate_approval_record(self, approval_id: str) -> dict[str, Any]:
        """Locate an approval record object inside the ledger JSON text.

        Returns the ledger-relative path, 1-based line/column range and the
        inclusive character span of the enclosing flat record object. This is
        the locator used to answer "which old approval no longer applies".
        """
        ledger_text = self.ledger_text()
        key_match = re.search(
            r'"approval_id"\s*:\s*"' + re.escape(approval_id) + r'"',
            ledger_text,
        )
        if key_match is None:
            raise KeyError(f"approval {approval_id!r} not found in ledger")

        obj_start = ledger_text.rfind("{", 0, key_match.start())
        if obj_start < 0:
            raise ValueError(f"enclosing record object not found for {approval_id}")

        depth = 0
        index = obj_start
        in_string = False
        escaped = False
        obj_end = obj_start
        while index < len(ledger_text):
            char = ledger_text[index]
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    obj_end = index
                    break
            index += 1

        start_line, start_col = offset_to_line_col(ledger_text, obj_start)
        end_line, end_col = offset_to_line_col(ledger_text, obj_end)
        return {
            "ledger_file": "ledger/approvals.json",
            "approval_id": approval_id,
            "line": start_line,
            "column": start_col,
            "end_line": end_line,
            "end_column": end_col,
            "span": Span(obj_start, obj_end).to_dict(),
            "record_slice": ledger_text[obj_start : obj_end + 1],
        }
