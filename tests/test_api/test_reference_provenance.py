"""Tests for optional reference provenance recording and the lookback tool.

The end-to-end scenario mirrors the editing-console workflow from the task:
one Markdown document yields several cut annotations; two same-text reference
links in two blocks bind to different definitions, one definition lives outside
the cut region, and an ordinary inline link serves as the control.  The cuts
are rearranged in business order, saved as token JSON and reopened through
``Token.from_dict`` / ``SyntaxTreeNode``; the final anchors, original
occurrences and definition positions must all stay consistent.
"""

from __future__ import annotations

from collections.abc import Sequence
import hashlib
import json
import pathlib
import subprocess
import sys
from typing import Any

import pytest

from markdown_it import MarkdownIt
from markdown_it.provenance import (
    CitationStatus,
    CutSpec,
    ProvenanceLedger,
    ProvenanceLookback,
    ProvenancePackage,
    ReferenceProvenance,
    iter_tokens,
)
from markdown_it.token import Token
from markdown_it.tree import SyntaxTreeNode

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

ACCEPTANCE_SRC = """# 发布页回查验收文档

## 业务注释一
第一条同名引用：[项目手册][handbook-a]，见块甲。

## 业务注释二
第二条同名引用：[项目手册][handbook-b]，见块乙。

普通行内链接对照：[官方站点](https://inline.example.com/path?q=1)。

当时未解析对照：[从未定义][missing-label] 与快捷 [ghost-short]。

## 定义附录（不进入截取选区）

[handbook-a]: https://docs.example.com/handbook-a "手册 A"
[handbook-b]: https://docs.example.com/handbook-b "手册 B"
"""

HANDBOOK_A_HREF = "https://docs.example.com/handbook-a"
HANDBOOK_B_HREF = "https://docs.example.com/handbook-b"
INLINE_HREF = "https://inline.example.com/path?q=1"


def _inline_indices(tokens: Sequence[Token]) -> list[int]:
    return [i for i, token in enumerate(tokens) if token.type == "inline"]


def _inline_text(token: Token) -> str:
    return "".join(
        child.content for child in (token.children or []) if child.type == "text"
    )


def _index_of_block(tokens: Sequence[Token], needle: str) -> int:
    for index in _inline_indices(tokens):
        if needle in _inline_text(tokens[index]):
            return index
    raise AssertionError(f"no inline block containing {needle!r}")


@pytest.fixture
def recorded() -> tuple[ReferenceProvenance, list[Token], ProvenanceLedger]:
    tool = ReferenceProvenance(MarkdownIt("commonmark"))
    tokens, ledger = tool.record(ACCEPTANCE_SRC)
    return tool, tokens, ledger


def test_recording_is_opt_in_and_does_not_change_default_parse() -> None:
    md = MarkdownIt("commonmark")
    plain_env: dict[str, Any] = {}
    plain_tokens = md.parse(ACCEPTANCE_SRC, plain_env)
    assert "reference_provenance_events" not in plain_env

    tool = ReferenceProvenance(MarkdownIt("commonmark"))
    prov_tokens, ledger = tool.record(ACCEPTANCE_SRC)

    # Provenance metadata is carried in token meta only; rendered HTML and the
    # token type/attribute stream are identical to a plain parse.
    assert md.render(ACCEPTANCE_SRC) == md.renderer.render(prov_tokens, md.options, {})
    assert [token.type for token in plain_tokens] == [
        token.type for token in prov_tokens
    ]
    assert [token.attrs for token in plain_tokens] == [
        token.attrs for token in prov_tokens
    ]
    assert ledger.source_sha256 == hashlib.sha256(ACCEPTANCE_SRC.encode()).hexdigest()


def test_ledger_records_independent_occurrences_and_targets(recorded):
    _tool, _tokens, ledger = recorded
    by_raw = {occ.raw: occ for occ in ledger.occurrences}

    occ_a = by_raw["[项目手册][handbook-a]"]
    occ_b = by_raw["[项目手册][handbook-b]"]
    occ_inline = by_raw["[官方站点](https://inline.example.com/path?q=1)"]
    occ_missing = by_raw["[从未定义][missing-label]"]
    occ_short = by_raw["[ghost-short]"]

    # Two same-text links in two blocks are independent occurrences.
    assert occ_a.id != occ_b.id
    assert occ_a.text == occ_b.text == "项目手册"
    assert occ_a.position.line == 4
    assert occ_b.position.line == 7
    assert occ_a.position.start != occ_b.position.start
    assert ACCEPTANCE_SRC[occ_a.position.start : occ_a.position.end] == occ_a.raw
    assert ACCEPTANCE_SRC[occ_b.position.start : occ_b.position.end] == occ_b.raw

    # They bind to different definitions / actual targets.
    assert occ_a.href == HANDBOOK_A_HREF
    assert occ_b.href == HANDBOOK_B_HREF
    def_a = occ_a.definition(ledger)
    def_b = occ_b.definition(ledger)
    assert def_a is not None and def_b is not None
    assert def_a.id == "def-handbook-a-14"
    assert def_b.id == "def-handbook-b-15"
    assert def_a.href == HANDBOOK_A_HREF
    assert def_b.href == HANDBOOK_B_HREF
    assert def_a.position.line == 15
    assert def_b.position.line == 16
    assert ACCEPTANCE_SRC[def_a.position.start : def_a.label_position.end].startswith(
        "[handbook-a]"
    )
    assert ACCEPTANCE_SRC[def_b.position.start : def_b.label_position.end].startswith(
        "[handbook-b]"
    )

    # Ordinary inline link is the control: target is intrinsic to the occurrence.
    assert occ_inline.status == CitationStatus.INLINE
    assert occ_inline.href == INLINE_HREF
    inline_def = occ_inline.definition(ledger)
    assert inline_def is not None
    assert inline_def.kind.value == "inline_destination"
    assert inline_def.href == INLINE_HREF
    assert inline_def.position == occ_inline.position

    # Genuinely unresolved citations are recorded as text evidence only.
    assert occ_missing.status == CitationStatus.UNRESOLVED
    assert occ_missing.evidence == "text"
    assert occ_missing.href is None and occ_missing.definition_id is None
    assert occ_short.status == CitationStatus.UNRESOLVED
    # The nested label ``[missing-label]`` inside the failed full citation is
    # not recorded as a second, independent occurrence.
    assert "[missing-label]" not in by_raw


def test_duplicate_label_keeps_effective_definition_and_duplicate_source():
    src = (
        '[dup]: https://first.example/one "first"\n\n'
        "块一 [同名][dup]。\n\n"
        "块二 [同名][dup]。\n\n"
        '[dup]: https://second.example/two "duplicate"\n'
    )
    tool = ReferenceProvenance(MarkdownIt("commonmark"))
    _tokens, ledger = tool.record(src)
    refs = ledger.by_label("DUP")
    assert len(refs) == 2
    assert all(occ.href == "https://first.example/one" for occ in refs)
    effective = ledger.effective_definition("DUP")
    assert effective is not None and effective.href == "https://first.example/one"
    duplicates = [d for d in ledger.definitions if d.label == "DUP" and not d.effective]
    assert len(duplicates) == 1
    assert duplicates[0].href == "https://second.example/two"
    assert duplicates[0].position is not None
    assert duplicates[0].position.line == 7
    # The parser environment still reports the losing duplicate as before.
    env: dict[str, Any] = {}
    MarkdownIt("commonmark").parse(src, env)
    assert env["references"]["DUP"]["href"] == "https://first.example/one"
    assert env["duplicate_refs"][0]["href"] == "https://second.example/two"


def _build_rearranged_package(recorded):
    _tool, tokens, ledger = recorded
    cuts = [
        CutSpec(
            "note-1",
            order=2,
            token_indices=[_index_of_block(tokens, "第一条同名引用")],
            title="业务注释一",
            text="第一条同名引用：[项目手册][handbook-a]，见块甲。",
        ),
        CutSpec(
            "note-2",
            order=1,
            token_indices=[_index_of_block(tokens, "第二条同名引用")],
            title="业务注释二",
            text="第二条同名引用：[项目手册][handbook-b]，见块乙。",
        ),
        CutSpec(
            "note-inline",
            order=3,
            token_indices=[_index_of_block(tokens, "普通行内链接对照")],
            title="行内对照",
        ),
        CutSpec(
            "note-missing",
            order=4,
            token_indices=[_index_of_block(tokens, "当时未解析对照")],
            title="未解析对照",
        ),
    ]
    package = ReferenceProvenance(MarkdownIt()).build_package(ledger, tokens, cuts)
    return package


def test_cut_report_distinguishes_filtered_text_only_and_unresolved(recorded):
    package = _build_rearranged_package(recorded)
    statuses = {entry.occurrence_id: entry for entry in package.cut_report()}
    by_raw = {occ.raw: occ for occ in package.ledger.occurrences}
    occ_a = by_raw["[项目手册][handbook-a]"]
    occ_b = by_raw["[项目手册][handbook-b]"]
    occ_inline = by_raw["[官方站点](https://inline.example.com/path?q=1)"]
    occ_missing = by_raw["[从未定义][missing-label]"]

    assert statuses[occ_a.id].package_status == "definition_filtered"
    assert statuses[occ_b.id].package_status == "definition_filtered"
    assert statuses[occ_a.id].definition_in_selection is False
    assert statuses[occ_b.id].definition_in_selection is False
    assert statuses[occ_inline.id].package_status == "inline"
    assert statuses[occ_missing.id].package_status == "unresolved"

    grouped = package.report_by_status()
    assert {e.occurrence_id for e in grouped["definition_filtered"]} == {
        occ_a.id,
        occ_b.id,
    }
    assert len(grouped["unresolved"]) == 2
    assert len(grouped["inline"]) == 1


def test_rearrange_save_reopen_keeps_anchor_occurrence_and_definition_consistent(
    recorded, tmp_path
):
    package = _build_rearranged_package(recorded)

    # Save the package as JSON and reopen from disk (true restart boundary).
    package_path = tmp_path / "provenance-package.json"
    package_path.write_text(package.to_json(), encoding="utf-8")
    reopened = ProvenancePackage.from_json(package_path.read_text(encoding="utf-8"))

    # Business order differs from source order: note-2 (handbook-b) first.
    view_tokens = reopened.view_tokens()
    link_ids_in_view = [
        token.meta.get("prov_id")
        for token in iter_tokens(view_tokens)
        if token.type == "link_open"
    ]
    assert link_ids_in_view == ["occ-0002", "occ-0001", "occ-0003"]

    # Token-tree save/restore path (SyntaxTreeNode collapses pairs and back).
    tree = SyntaxTreeNode(view_tokens)
    restored = tree.to_tokens()
    md = MarkdownIt("commonmark")
    html = md.renderer.render(restored, md.options, {})

    # Final anchors: rearranged order, but each target is the one recorded for
    # that exact original occurrence / effective definition.
    anchor_hrefs = [
        token.attrs["href"]
        for token in iter_tokens(restored)
        if token.type == "link_open"
    ]
    assert anchor_hrefs == [HANDBOOK_B_HREF, HANDBOOK_A_HREF, INLINE_HREF]
    assert HANDBOOK_A_HREF in html and HANDBOOK_B_HREF in html
    assert INLINE_HREF in html
    # The unresolved paragraph stays literal text after token restore.
    assert "[从未定义][missing-label]" in html

    lookback = ProvenanceLookback(reopened.ledger, reopened)
    report = lookback.reconcile_tokens(restored)
    assert report.all_anchors_consistent
    by_id = {finding.occurrence_id: finding for finding in report.anchors}

    finding_b = by_id["occ-0002"]
    finding_a = by_id["occ-0001"]
    finding_inline = by_id["occ-0003"]
    assert finding_b.occurrence is not None and finding_b.definition is not None
    assert finding_a.occurrence is not None and finding_a.definition is not None
    assert finding_b.definition.position is not None
    assert finding_a.definition.position is not None
    assert finding_inline.definition is not None

    # Display position is first; original citation line is still line 7.
    assert finding_b.token_index < finding_a.token_index
    assert finding_b.occurrence.position.line == 7
    assert finding_a.occurrence.position.line == 4
    # Definition positions point at the unselected appendix (lines 16 / 15).
    assert finding_b.definition.position.line == 16
    assert finding_a.definition.position.line == 15
    assert finding_b.package_status == "definition_filtered"
    assert finding_a.package_status == "definition_filtered"
    assert finding_inline.definition.kind.value == "inline_destination"

    # Ledger positions survive JSON round trip byte-for-byte.
    original_ledger = recorded[2]
    for occ_id in ("occ-0001", "occ-0002", "occ-0003"):
        before = original_ledger.get(occ_id)
        after = reopened.ledger.get(occ_id)
        assert before is not None and after is not None
        assert before.position.to_dict() == after.position.to_dict()
        assert before.raw == after.raw and before.href == after.href
    for def_id in ("def-handbook-a-14", "def-handbook-b-15"):
        before_def = original_ledger.get_definition(def_id)
        after_def = reopened.ledger.get_definition(def_id)
        assert before_def is not None and after_def is not None
        assert before_def.position is not None and after_def.position is not None
        assert before_def.position.to_dict() == after_def.position.to_dict()
        assert before_def.href == after_def.href


def test_text_only_channel_is_distinguishable_from_unresolved(recorded):
    package = _build_rearranged_package(recorded)
    lookback = ProvenanceLookback(package.ledger, package)

    # The note-1 excerpt transported as raw text and re-parsed by a publish
    # page that has no definitions: the reference stays literal text.
    note1 = package.selection("note-1")
    piece1 = next(piece for piece in package.pieces if piece.selection_id == "note-1")
    assert piece1.text is not None
    fresh = MarkdownIt("commonmark")
    rendered = fresh.render(piece1.text)
    assert "<a " not in rendered
    assert "[项目手册][handbook-a]" in rendered

    findings = lookback.reconcile_text(piece1.text, note1)
    assert len(findings) == 1
    text_finding = findings[0]
    assert text_finding.view_status == "text_only"
    assert text_finding.original_status == "resolved"
    assert text_finding.matched_occurrence_id == "occ-0001"
    assert text_finding.expected_href == HANDBOOK_A_HREF
    assert text_finding.definition is not None
    assert text_finding.definition.position is not None
    assert text_finding.definition.position.line == 15

    # A genuinely unresolved excerpt classifies as unresolved, not text_only.
    note_missing = package.selection("note-missing")
    missing_piece = next(
        piece for piece in package.pieces if piece.selection_id == "note-missing"
    )
    missing_text = "当时未解析对照：[从未定义][missing-label] 与快捷 [ghost-short]。"
    assert missing_piece is not None
    unresolved_findings = lookback.reconcile_text(missing_text, note_missing)
    statuses = {f.text: f.view_status for f in unresolved_findings}
    assert statuses["[从未定义][missing-label]"] == "unresolved"
    assert all(f.matched_occurrence_id for f in unresolved_findings)


def test_reordering_does_not_change_identity_relations(recorded):
    tokens = recorded[1]
    ledger = recorded[2]
    block_a = _index_of_block(tokens, "第一条同名引用")
    block_b = _index_of_block(tokens, "第二条同名引用")

    order_ab = ReferenceProvenance().build_package(
        ledger,
        tokens,
        [
            CutSpec("a", order=0, token_indices=[block_a]),
            CutSpec("b", order=1, token_indices=[block_b]),
        ],
    )
    order_ba = ReferenceProvenance().build_package(
        ledger,
        tokens,
        [
            CutSpec("a", order=1, token_indices=[block_a]),
            CutSpec("b", order=0, token_indices=[block_b]),
        ],
    )

    view_ab = order_ab.view_tokens()
    view_ba = order_ba.view_tokens()
    ids_ab = [t.meta["prov_id"] for t in iter_tokens(view_ab) if t.type == "link_open"]
    ids_ba = [t.meta["prov_id"] for t in iter_tokens(view_ba) if t.type == "link_open"]
    assert ids_ab == ["occ-0001", "occ-0002"]
    assert ids_ba == ["occ-0002", "occ-0001"]

    for package, view in ((order_ab, view_ab), (order_ba, view_ba)):
        report = ProvenanceLookback(ledger, package).reconcile_tokens(view)
        assert report.all_anchors_consistent
        by_id = {f.occurrence_id: f for f in report.anchors}
        occ_ab = by_id["occ-0001"].occurrence
        occ_ba = by_id["occ-0002"].occurrence
        assert occ_ab is not None and occ_ba is not None
        assert occ_ab.position.line == 4
        assert occ_ba.position.line == 7


def test_nested_brackets_and_render_parity():
    src = (
        "See [outer [nested] text][ref-a] and [shortcut] here.\n\n"
        '[escaped \\[b\\]](https://x.example/a "t") inline.\n\n'
        "[ref-a]: https://a.example\n\n"
        "[shortcut]: https://s.example\n"
    )
    md = MarkdownIt("commonmark")
    tool = ReferenceProvenance(md)
    tokens, ledger = tool.record(src)

    raws = [occ.raw for occ in ledger.occurrences]
    assert raws == [
        "[outer [nested] text][ref-a]",
        "[shortcut]",
        r'[escaped \[b\]](https://x.example/a "t")',
    ]
    assert all(
        src[occ.position.start : occ.position.end] == occ.raw
        for occ in ledger.occurrences
    )
    assert ledger.by_label("REF-A")[0].href == "https://a.example"
    assert ledger.by_label("SHORTCUT")[0].href == "https://s.example"
    # Recording only adds token meta; the rendered HTML is unchanged.
    assert md.render(src) == md.renderer.render(tokens, md.options, {})
    # Silent validation probes (parseLinkLabel/skipToken) must not emit
    # duplicate miss records for the nested bracket group.
    assert sum(occ.kind == "reference_text" for occ in ledger.occurrences) == 0


def test_cli_provenance_json(tmp_path, capsys, monkeypatch):
    from markdown_it.cli import parse as cli_parse

    source = tmp_path / "notes.md"
    source.write_text(
        "See [手册][a] and [site](https://x.example).\n\n[a]: https://a.example\n",
        encoding="utf-8",
    )
    exit_code = cli_parse.main(["--provenance", str(source)])
    assert exit_code == 0
    captured = capsys.readouterr().out
    data = json.loads(captured)
    assert data["format"] == "markdown-it-provenance-ledger/1"
    raws = {occ["raw"] for occ in data["occurrences"]}
    assert "[手册][a]" in raws
    assert "[site](https://x.example)" in raws
    assert any(
        d["label"] == "A" and d["href"] == "https://a.example"
        for d in data["definitions"]
    )


def test_acceptance_script_runs_and_reports_ok():
    script = REPO_ROOT / "scripts" / "verify_reference_provenance.py"
    assert script.exists()
    result = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ACCEPTANCE_OK" in result.stdout
