"""End-to-end acceptance check for optional reference provenance recording.

This script enacts the task's verification scenario:

* one Markdown document contains two same-text reference links in two blocks
  that bind to *different* definitions (``handbook-a`` / ``handbook-b``);
* both definitions live in an appendix that is never part of the cut regions;
* one ordinary inline link is the control;
* one citation was genuinely unresolved at parse time.

The editing console cuts the four annotation blocks, the publish page
rearranges them in business order, the package is serialized to JSON and
reopened from disk, and the restored tokens are rebuilt through
``SyntaxTreeNode`` before rendering.  The script then checks that the final
anchors, the original citation positions and the definition positions are each
consistent, and that the ``definition_filtered`` / ``text_only`` /
``unresolved`` evidence states are distinguishable.

Run with the project environment, e.g.::

    .venv/bin/python scripts/verify_reference_provenance.py

Exits non-zero if any acceptance check fails.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys
import tempfile

# Allow running straight from a checkout without an editable install.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from markdown_it import MarkdownIt  # noqa: E402
from markdown_it.provenance import (  # noqa: E402
    CutSpec,
    ProvenanceLookback,
    ProvenancePackage,
    ReferenceProvenance,
    iter_tokens,
)
from markdown_it.tree import SyntaxTreeNode  # noqa: E402

ACCEPTANCE_DOCUMENT = """# 发布页回查验收文档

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

HANDBOOK_A = "https://docs.example.com/handbook-a"
HANDBOOK_B = "https://docs.example.com/handbook-b"
INLINE = "https://inline.example.com/path?q=1"


class CheckRecorder:
    """Collect named acceptance checks and render a Chinese report."""

    def __init__(self) -> None:
        self.checks: list[tuple[str, bool, str]] = []

    def check(self, name: str, condition: bool, detail: str = "") -> None:
        self.checks.append((name, bool(condition), detail))
        mark = "✅" if condition else "❌"
        line = f"{mark} {name}"
        if detail:
            line += f" — {detail}"
        print(line)

    @property
    def ok(self) -> bool:
        return all(passed for _, passed, _ in self.checks)


def _inline_index(tokens: list, needle: str) -> int:
    for index, token in enumerate(tokens):
        if token.type != "inline" or token.children is None:
            continue
        text = "".join(
            child.content for child in token.children if child.type == "text"
        )
        if needle in text:
            return index
    raise RuntimeError(f"未找到包含 {needle!r} 的块")


def run() -> int:
    print("=" * 72)
    print("引用来历回查 · 端到端验收")
    print("=" * 72)
    checks = CheckRecorder()

    md = MarkdownIt("commonmark")
    tool = ReferenceProvenance(md)

    # 1) 原文解析 + 来历记录 -------------------------------------------------
    tokens, ledger = tool.record(ACCEPTANCE_DOCUMENT)
    by_raw = {occ.raw: occ for occ in ledger.occurrences}
    occ_a = by_raw["[项目手册][handbook-a]"]
    occ_b = by_raw["[项目手册][handbook-b]"]
    occ_inline = by_raw["[官方站点](https://inline.example.com/path?q=1)"]
    occ_missing = by_raw["[从未定义][missing-label]"]
    occ_short = by_raw["[ghost-short]"]

    print("\n[1] 原文中的独立出现记录")
    for occ in ledger.occurrences:
        print(
            f"    {occ.id} {occ.status.value:>20} 行{occ.position.line:<2} "
            f"列{occ.position.column:<3} {occ.ref_form or '-':<9} "
            f"{occ.text!r} -> {occ.href or '（无链接）'}"
        )

    checks.check(
        "两条同文本链接是独立出现",
        occ_a.id != occ_b.id and occ_a.text == occ_b.text == "项目手册",
        f"{occ_a.id}@行{occ_a.position.line} vs {occ_b.id}@行{occ_b.position.line}",
    )
    checks.check(
        "同名链接来自不同定义与实际目标",
        occ_a.href == HANDBOOK_A and occ_b.href == HANDBOOK_B,
        f"{occ_a.definition(ledger).href} / {occ_b.definition(ledger).href}",
    )
    def_a = occ_a.definition(ledger)
    def_b = occ_b.definition(ledger)
    checks.check(
        "定义来源记录到原文位置",
        def_a is not None
        and def_b is not None
        and def_a.position.line == 15
        and def_b.position.line == 16,
        f"handbook-a 定义@行{def_a.position.line if def_a else '?'}，"
        f"handbook-b 定义@行{def_b.position.line if def_b else '?'}",
    )
    checks.check(
        "出现位置偏移指向原文同一片段",
        ACCEPTANCE_DOCUMENT[occ_a.position.start : occ_a.position.end] == occ_a.raw
        and ACCEPTANCE_DOCUMENT[occ_b.position.start : occ_b.position.end] == occ_b.raw,
        "offset/raw 一致",
    )
    checks.check(
        "普通行内链接作为对照记录",
        occ_inline.status.value == "inline"
        and occ_inline.href == INLINE
        and occ_inline.definition(ledger).kind.value == "inline_destination",
        "目标内联在出现位置本身",
    )
    checks.check(
        "当时确实未解析可识别",
        occ_missing.status.value == "unresolved"
        and occ_short.status.value == "unresolved"
        and occ_missing.definition_id is None
        and "[missing-label]" not in by_raw,
        "完整引用与快捷引用均为 unresolved，嵌套标签未重复计数",
    )

    # 2) 截取选区（业务顺序与原文顺序不同） ----------------------------------
    print("\n[2] 截取注释选区并按业务顺序重排")
    cuts = [
        CutSpec(
            "note-1",
            order=2,
            token_indices=[_inline_index(tokens, "第一条同名引用")],
            title="业务注释一",
            text="第一条同名引用：[项目手册][handbook-a]，见块甲。",
        ),
        CutSpec(
            "note-2",
            order=1,
            token_indices=[_inline_index(tokens, "第二条同名引用")],
            title="业务注释二",
            text="第二条同名引用：[项目手册][handbook-b]，见块乙。",
        ),
        CutSpec(
            "note-inline",
            order=3,
            token_indices=[_inline_index(tokens, "普通行内链接对照")],
            title="行内对照",
        ),
        CutSpec(
            "note-missing",
            order=4,
            token_indices=[_inline_index(tokens, "当时未解析对照")],
            title="未解析对照",
        ),
    ]
    package = tool.build_package(ledger, tokens, cuts)
    report = {entry.occurrence_id: entry for entry in package.cut_report()}
    for entry in package.cut_report():
        print(
            f"    {entry.occurrence_id} -> {entry.package_status} "
            f"(selection={entry.selection_id}, definition_in_selection="
            f"{entry.definition_in_selection})"
        )

    checks.check(
        "定义被过滤状态可区分",
        report[occ_a.id].package_status == "definition_filtered"
        and report[occ_b.id].package_status == "definition_filtered"
        and report[occ_a.id].definition_in_selection is False
        and report[occ_b.id].definition_in_selection is False,
        "两条引用的定义均在未选中的附录中，来历仍保留",
    )
    checks.check(
        "行内对照在裁切包中为 inline",
        report[occ_inline.id].package_status == "inline",
    )
    checks.check(
        "未解析引用在裁切包中仍为 unresolved",
        report[occ_missing.id].package_status == "unresolved",
    )

    # 3) 保存为 JSON 并从磁盘重开 -------------------------------------------
    print("\n[3] 保存 token/来历包并重开、重建 token 树")
    with tempfile.TemporaryDirectory() as tmpdir:
        package_path = Path(tmpdir) / "cut-package.json"
        package_path.write_text(package.to_json(), encoding="utf-8")
        reopened = ProvenancePackage.from_json(package_path.read_text(encoding="utf-8"))

    view_tokens = reopened.view_tokens()
    tree = SyntaxTreeNode(view_tokens)
    restored_tokens = tree.to_tokens()
    html = md.renderer.render(restored_tokens, md.options, {})

    view_ids = [
        token.meta.get("prov_id")
        for token in iter_tokens(view_tokens)
        if token.type == "link_open"
    ]
    anchor_hrefs = [
        str(token.attrs.get("href", ""))
        for token in iter_tokens(restored_tokens)
        if token.type == "link_open"
    ]
    print(f"    重排后锚点顺序: {view_ids}")
    print(f"    最终 href 顺序: {anchor_hrefs}")
    html_hrefs = re.findall(r'<a\s[^>]*href="([^"]+)"', html)
    print(f"    HTML 中 href 顺序: {html_hrefs}")

    checks.check(
        "重排后最终锚点按业务顺序组合且目标各自正确",
        view_ids == ["occ-0002", "occ-0001", "occ-0003"]
        and anchor_hrefs == [HANDBOOK_B, HANDBOOK_A, INLINE]
        and html_hrefs == [HANDBOOK_B, HANDBOOK_A, INLINE],
        "note-2 在前，handbook-b 目标不被位置替换",
    )

    lookback = ProvenanceLookback(reopened.ledger, reopened)
    reconciliation = lookback.reconcile_tokens(restored_tokens)
    by_id = {finding.occurrence_id: finding for finding in reconciliation.anchors}
    checks.check(
        "重开后每个锚点都能查回原引用且目标一致",
        reconciliation.all_anchors_consistent
        and set(by_id) == {"occ-0001", "occ-0002", "occ-0003"},
        "href == 记录目标 == 当时生效定义目标",
    )
    finding_a = by_id["occ-0001"]
    finding_b = by_id["occ-0002"]
    checks.check(
        "当前展示位置不改变原引用/定义位置",
        finding_b.token_index < finding_a.token_index
        and finding_a.occurrence.position.line == 4
        and finding_b.occurrence.position.line == 7
        and finding_a.definition.position.line == 15
        and finding_b.definition.position.line == 16,
        "展示顺序 b→a；原引用行 4/7、定义行 15/16 不变",
    )

    # 4) 纯文本通道：只有文本证据时的 text_only 状态 --------------------------
    print("\n[4] 纯文本通道（片段单独重解析、无定义）")
    note1 = reopened.selection("note-1")
    piece1 = next(piece for piece in reopened.pieces if piece.selection_id == "note-1")
    fresh_html = MarkdownIt("commonmark").render(piece1.text or "")
    text_findings = lookback.reconcile_text(piece1.text or "", note1)
    text_finding = text_findings[0] if text_findings else None
    print(f"    单独重解析产物: {fresh_html.strip()}")
    if text_finding:
        print(
            f"    文本回查: {text_finding.text} -> {text_finding.matched_occurrence_id} "
            f"view={text_finding.view_status} original={text_finding.original_status} "
            f"target={text_finding.expected_href}"
        )
    checks.check(
        "只有文本证据的引用可标为 text_only 并仍链回原关系",
        "<a " not in fresh_html
        and text_finding is not None
        and text_finding.view_status == "text_only"
        and text_finding.original_status == "resolved"
        and text_finding.matched_occurrence_id == "occ-0001"
        and text_finding.expected_href == HANDBOOK_A,
        "文本通道无锚点，但台账保留原引用与生效定义",
    )
    missing_text = "当时未解析对照：[从未定义][missing-label]。"
    missing_findings = lookback.reconcile_text(
        missing_text, reopened.selection("note-missing")
    )
    missing_finding = next(
        (f for f in missing_findings if f.text == "[从未定义][missing-label]"), None
    )
    checks.check(
        "text_only 与当时确实未解析可区分",
        missing_finding is not None
        and missing_finding.view_status == "unresolved"
        and missing_finding.matched_occurrence_id == "occ-0004",
        "原档无定义 -> unresolved；原档已解析但文本通道丢锚 -> text_only",
    )

    # 5) 序列化稳定性 --------------------------------------------------------
    print("\n[5] JSON 往返后位置记录一致")
    ledger_copy = ProvenancePackage.from_json(reopened.to_json()).ledger
    pos_ok = all(
        reopened.ledger.get(oid).position.to_dict()
        == ledger_copy.get(oid).position.to_dict()
        for oid in ("occ-0001", "occ-0002", "occ-0003", "occ-0004")
    )
    def_ok = all(
        reopened.ledger.get_definition(did).position.to_dict()
        == ledger_copy.get_definition(did).position.to_dict()
        for did in ("def-handbook-a-14", "def-handbook-b-15")
    )
    checks.check("台账与包两次 JSON 往返后位置一致", pos_ok and def_ok)

    print("\n" + "=" * 72)
    if checks.ok:
        print(
            "ACCEPTANCE_OK: 最终锚点、原引用位置、定义位置全部一致；三种证据状态可区分。"
        )
        return 0
    print("ACCEPTANCE_FAILED: 存在未通过的验收项。")
    return 1


if __name__ == "__main__":
    sys.exit(run())
