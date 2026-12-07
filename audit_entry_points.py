#!/usr/bin/env python3
"""FB-58642 — tinyhtml5 调用入口对照的可复现实验脚本。

沿真实调用路径对照三个入口：
  A. tinyhtml5.parse(doc)                       默认返回 <html> 根（get_document(False)）
  B. HTMLParser().parse(doc, full_tree=True)      完整文档节点（get_document(True)）
  C. HTMLParser().parse_fragment(body, container="body")  正文片段（get_fragment()）

另含：插入阶段追踪、注释落点矩阵、同一 parser 复用复核、仅根输出旧文件的恢复实验。
仅依赖标准库 + 仓库内 tinyhtml5；仓库自带的 tests.test_tree_construction.serialize
作为项目自己的树契约渲染器（它认识 ET.Comment 与合成的 <!DOCTYPE> 节点）。

运行：.venv/bin/python audit_entry_points.py
"""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import tinyhtml5  # noqa: E402
from tinyhtml5 import constants as html_constants  # noqa: E402
from tinyhtml5 import parse  # noqa: E402
from tinyhtml5.parser import HTMLParser  # noqa: E402
from tests.test_tree_construction import serialize as repo_serialize  # noqa: E402

XHTML = "http://www.w3.org/1999/xhtml"
MARK = "ARCHIVE-MAINT"

# 同一条维护注释在根前 / 正文 / 根后各出现一次，字面完全相同。
DOC = f"""\
<!-- {MARK} -->
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>归档文档</title>
</head>
<body>
<!-- {MARK} -->
<h1>归档标题</h1>
<p>正文段落，含 <strong>加粗</strong> 与 <a href="/x">链接</a>。</p>
</body>
</html>
<!-- {MARK} -->
"""

# 直接从短文档的 <body>…</body> 中切出正文内部标记，作为“可独立解析的片段”输入。
BODY_INNER = DOC.split("<body>", 1)[1].split("</body>", 1)[0]

DOC2 = (
    '<!DOCTYPE html><html lang="en"><head><title>Second document</title></head>'
    f'<body><!-- SECOND-DOC-MARKER --><p>第二份文档：复用同一 parser。</p></body></html>'
)

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


def hr(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def short_tag(node: ET.Element) -> str:
    tag = node.tag
    if tag == ET.Comment:
        return f"#comment({(node.text or '').strip()!r})"
    if tag == "<!DOCTYPE>":
        return f"<!DOCTYPE name={node.text!r} public={node.get('publicId')!r} system={node.get('systemId')!r}>"
    if isinstance(tag, str):
        if tag.startswith("{"):
            return tag[1:].split("}", 1)[1]
        return tag
    return repr(tag)


def build_parent_map(root: ET.Element) -> dict[int, ET.Element]:
    parent_map: dict[int, ET.Element] = {}
    for parent in root.iter():
        for child in list(parent):
            parent_map[id(child)] = parent
    return parent_map


def chain_of(root: ET.Element, node: ET.Element, parent_map: dict[int, ET.Element]) -> list[str]:
    chain = [short_tag(node)]
    cur = node
    while id(cur) in parent_map:
        cur = parent_map[id(cur)]
        chain.append(short_tag(cur))
    return list(reversed(chain))


def special_inventory(root: ET.Element, marker: str | None = None) -> list[dict]:
    """列出从该返回根可达的全部 doctype / comment 节点及其父级链与兄弟序号。"""
    parent_map = build_parent_map(root)
    rows = []
    for node in root.iter():
        kind = None
        if node.tag == ET.Comment:
            kind = "comment"
        elif node.tag == "<!DOCTYPE>":
            kind = "doctype"
        if kind is None:
            continue
        if marker is not None and kind == "comment" and marker not in (node.text or ""):
            continue
        parent = parent_map.get(id(node))
        if parent is None:
            sibling_pos = "root"
        else:
            kids = list(parent)
            sibling_pos = f"{kids.index(node) + 1}/{len(kids)}"
        rows.append({
            "kind": kind,
            "text": node.text,
            "chain": chain_of(root, node, parent_map),
            "sibling": sibling_pos,
        })
    return rows


def print_inventory(root: ET.Element, marker: str | None = None) -> None:
    rows = special_inventory(root, marker)
    if not rows:
        print("  （无可观察的 doctype/comment 节点）")
    for row in rows:
        print(f"  - {row['kind']:8s} sibling={row['sibling']:>5}  "
              f"父级链: {' > '.join(row['chain'])}")
    return rows


def et_serialize(root: ET.Element) -> tuple[str, str]:
    """消费者手中“实际的序列化路径”：xml.etree.ElementTree.tostring。"""
    try:
        return "ok", ET.tostring(root, encoding="unicode")
    except Exception as exc:  # noqa: BLE001 — 实验要原样记录序列化失败
        return "raised", f"{type(exc).__name__}: {exc}"


def print_et_serialization(label: str, root: ET.Element) -> None:
    status, output = et_serialize(root)
    print(f"  ET.tostring({label}) -> {status}")
    if status == "ok":
        for line in output.splitlines() or [output]:
            print(f"    | {line}")
    else:
        print(f"    | {output}")


def repo_contract_render(root: ET.Element) -> str:
    """复用 tests/test_tree_construction.py 的项目契约渲染器（skip=False），
    并按测试自身的方式去掉 Clark 命名空间 URI 包裹。"""
    lines = list(repo_serialize(root, skip=False))
    for uri, prefix_name in html_constants.prefixes.items():
        lines = [line.replace(f"{{{uri}}}", "" if prefix_name == "html" else f"{prefix_name} ")
                 for line in lines]
    return "\n".join(lines)


class InsertionTracer:
    """包装 TreeBuilder.insert_comment / insert_doctype，记录插入瞬间的阶段与目的地。"""

    def __init__(self, parser: HTMLParser):
        self.events: list[tuple] = []
        tree = parser.tree
        orig_comment = tree.insert_comment
        orig_doctype = tree.insert_doctype

        def traced_comment(token, parent):
            phase = type(parser.phase).__name__ if hasattr(parser, "phase") else "?"
            self.events.append((
                "comment", phase, self.parent_desc(parent),
                (token.get("data") or "").strip(),
            ))
            return orig_comment(token, parent)

        def traced_doctype(token):
            phase = type(parser.phase).__name__ if hasattr(parser, "phase") else "?"
            self.events.append((
                "doctype", phase, "TreeBuilder.document(Document)", token.get("name"),
            ))
            return orig_doctype(token)

        tree.insert_comment = traced_comment  # type: ignore[method-assign]
        tree.insert_doctype = traced_doctype  # type: ignore[method-assign]

    @staticmethod
    def parent_desc(parent) -> str:
        cls = type(parent).__name__
        name = getattr(parent, "name", None)
        return f"{cls}({name})" if name else cls

    def print_events(self) -> None:
        for idx, (kind, phase, dest, detail) in enumerate(self.events, 1):
            print(f"  #{idx} {kind:8s} 插入阶段={phase:22s} 目的地={dest:28s} 内容={detail!r}")


def fingerprint(root: ET.Element) -> str:
    return hashlib.sha256(repo_contract_render(root).encode("utf-8")).hexdigest()[:16]


VOID_ELEMENTS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
})


def _escape_html_text(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _escape_html_attr(value: str) -> str:
    return (_escape_html_text(value)
            .replace('"', "&quot;")
            .replace("\n", "&#10;"))


def html_contract_serialize(node: ET.Element) -> str:
    """审计脚本内置的“懂节点契约”的 HTML 导出器。

    tinyhtml5 包本身不带序列化器；消费者直接用 ET.tostring 时，合成的
    <!DOCTYPE> 节点与 DOCUMENT_ROOT/DOCUMENT_FRAGMENT 包裹根会暴露问题。
    这里按树的真实节点类型导出：ET.Comment -> 注释；合成 doctype ->
    <!DOCTYPE ...>；Clark 命名空间标签取本地名；text/tail 顺序保留。
    """
    tag = node.tag
    if tag == ET.Comment:
        return f"<!--{node.text or ''}-->"
    if tag == "<!DOCTYPE>":
        name = node.text or "html"
        public_id = node.get("publicId")
        system_id = node.get("systemId")
        if public_id:
            return f'<!DOCTYPE {name} PUBLIC "{public_id}" "{system_id or ""}">'
        if system_id:
            return f'<!DOCTYPE {name} SYSTEM "{system_id}">'
        return f"<!DOCTYPE {name}>"
    if tag in ("DOCUMENT_ROOT", "DOCUMENT_FRAGMENT"):
        parts = [_escape_html_text(node.text)] if node.text else []
        for child in node:
            parts.append(html_contract_serialize(child))
            if child.tail:
                parts.append(_escape_html_text(child.tail))
        return "".join(parts)

    name = short_tag(node)
    attrs = "".join(
        f' {key}="{_escape_html_attr(value)}"'
        for key, value in node.attrib.items()
        if value is not None
    )
    if name in VOID_ELEMENTS and not len(node) and not node.text:
        return f"<{name}{attrs}>"
    parts = [f"<{name}{attrs}>"]
    if node.text:
        parts.append(_escape_html_text(node.text))
    for child in node:
        parts.append(html_contract_serialize(child))
        if child.tail:
            parts.append(_escape_html_text(child.tail))
    parts.append(f"</{name}>")
    return "".join(parts)


# ---------------------------------------------------------------------------
hr("样例原文 D（三条相同注释：根前 / 正文 / 根后；保留文档类型）")
print(DOC)
print("--- 从 <body> 切出的片段输入 BODY_INNER（repr）---")
print(repr(BODY_INNER))

# ---------------------------------------------------------------------------
hr("入口 A：tinyhtml5.parse(DOC) —— 模块公开入口，默认返回 <html> 根")
root_a = parse(DOC)
print("返回对象:", type(root_a).__module__ + "." + type(root_a).__name__)
print("返回根 tag:", repr(root_a.tag))
print("可达 doctype/comment 清单：")
rows_a = print_inventory(root_a, marker=MARK)
print("项目契约渲染（tests 序列化器，去命名空间包裹）：")
for line in repo_contract_render(root_a).splitlines():
    print("    | " + line)
print_et_serialization("默认根", root_a)
check("A 返回 XHTML html 根", root_a.tag == f"{{{XHTML}}}html", repr(root_a.tag))
check("A 只能看到正文内 1 条 MARK 注释且父级链为 html>body>comment",
      len(rows_a) == 1
      and rows_a[0]["chain"] == ["html", "body", f"#comment({MARK!r})"],
      str([r["chain"] for r in rows_a]))
check("A 看不到文档类型", not any(r["kind"] == "doctype" for r in rows_a))
status_a, out_a = et_serialize(root_a)
check("A 的 ET.tostring 成功且仅含 1 条 MARK 注释",
      status_a == "ok" and out_a.count("<!--") == 1 and MARK in out_a,
      f"status={status_a} comment-open-count={out_a.count('<!--') if status_a=='ok' else '-'}")

# 模块入口与 HTMLParser 直连是同一条调用链（tinyhtml5/__init__.py:14, parser.py:22-56）。
root_a_direct = HTMLParser(True).parse(DOC)
check("模块 parse 与 HTMLParser(True).parse 同根 tag",
      root_a_direct.tag == root_a.tag)

# ---------------------------------------------------------------------------
hr("入口 B：HTMLParser().parse(DOC, full_tree=True) —— 完整文档节点")
parser_b = HTMLParser(namespace_html_elements=True)
tracer_b = InsertionTracer(parser_b)
root_b = parser_b.parse(DOC, full_tree=True)
print("返回对象:", type(root_b).__module__ + "." + type(root_b).__name__)
print("返回根 tag:", repr(root_b.tag), "（TreeBuilder.get_document(True) 返回 document._element）")
print("插入阶段事件（包装 insert_comment/insert_doctype 实测）：")
tracer_b.print_events()
print("可达 doctype/comment 清单（文档顺序）：")
rows_b = print_inventory(root_b, marker=MARK)
print("DOCUMENT_ROOT 直接子节点顺序：")
for idx, child in enumerate(list(root_b), 1):
    print(f"  child#{idx}: {short_tag(child)}")
print("项目契约渲染：")
for line in repo_contract_render(root_b).splitlines():
    print("    | " + line)
print_et_serialization("完整树（裸 <!DOCTYPE html>，无 public/system）", root_b)
check("B 返回合成 DOCUMENT_ROOT", root_b.tag == "DOCUMENT_ROOT")
top_kinds = [short_tag(c).split("(")[0] for c in list(root_b)]
check("B 顶层顺序 = 注释, <!DOCTYPE>, html, 注释",
      [c.tag for c in list(root_b)] == [ET.Comment, "<!DOCTYPE>",
                                        f"{{{XHTML}}}html", ET.Comment],
      str(top_kinds))
check("B 共保留 3 条 MARK 注释 + 1 个 doctype",
      len([r for r in rows_b if r["kind"] == "comment"]) == 3
      and len([r for r in rows_b if r["kind"] == "doctype"]) == 1)
status_b, out_b = et_serialize(root_b)
check("B 的裸 doctype 使标准 ET.tostring 抛 TypeError(None 属性)",
      status_b == "raised" and "TypeError" in out_b and "NoneType" in out_b, out_b)
check("B 的解析错误列表为空（样例本身合规）", parser_b.errors == [], str(parser_b.errors))

# 带 PUBLIC/SYSTEM id 的 doctype：ET 路径不崩溃，但合成 doctype 元素会被写成畸形标记。
hr("附：带 PUBLIC/SYSTEM 的 doctype 走 ET.tostring 的真实形态")
doc_ids = ('<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01//EN" '
           '"http://www.w3.org/TR/html4/strict.dtd"><html><body><p>x</p></body></html>')
root_ids = HTMLParser().parse(doc_ids, full_tree=True)
print_et_serialization("完整树+带 id doctype", root_ids)
print("项目契约渲染 doctype 行：",
      [ln for ln in repo_contract_render(root_ids).splitlines() if "DOCTYPE" in ln])

# 模块函数通过 **kwargs 透传 full_tree（tinyhtml5.parse 未显式声明该参数）。
root_b_module = tinyhtml5.parse(DOC, full_tree=True)
check("tinyhtml5.parse(DOC, full_tree=True) 同样到达 DOCUMENT_ROOT",
      root_b_module.tag == "DOCUMENT_ROOT" and len(list(root_b_module)) == 4)

# ---------------------------------------------------------------------------
hr("入口 C：HTMLParser().parse_fragment(BODY_INNER, container='body') —— 正文片段")
parser_c = HTMLParser(namespace_html_elements=True)
tracer_c = InsertionTracer(parser_c)
root_c = parser_c.parse_fragment(BODY_INNER, container="body")
print("返回对象:", type(root_c).__module__ + "." + type(root_c).__name__)
print("返回根 tag:", repr(root_c.tag), "（TreeBuilder.get_fragment() 返回 fragment._element）")
print("插入阶段事件：")
tracer_c.print_events()
print("可达 doctype/comment 清单：")
rows_c = print_inventory(root_c, marker=MARK)
print("项目契约渲染：")
for line in repo_contract_render(root_c).splitlines():
    print("    | " + line)
print_et_serialization("片段根", root_c)
check("C 返回合成 DOCUMENT_FRAGMENT", root_c.tag == "DOCUMENT_FRAGMENT")
check("C 保留正文那条 MARK 注释（父级即片段根）",
      len(rows_c) == 1 and rows_c[0]["chain"] == ["DOCUMENT_FRAGMENT", f"#comment({MARK!r})"],
      str([r["chain"] for r in rows_c]))
check("C 不含 doctype（片段上下文没有 initial 阶段）",
      not any(r["kind"] == "doctype" for r in special_inventory(root_c)))
status_c, out_c = et_serialize(root_c)
check("C 的 ET.tostring 成功并保留注释",
      status_c == "ok" and out_c.count("<!--") == 1 and MARK in out_c,
      f"status={status_c}")

# 默认 container="div" 对本正文内容落点相同（reset_insertion_mode 都落到 in body）。
root_c_div = HTMLParser().parse_fragment(BODY_INNER)
rows_c_div = special_inventory(root_c_div, marker=MARK)
check("C 默认 container='div' 与 container='body' 注释落点一致",
      root_c_div.tag == "DOCUMENT_FRAGMENT"
      and [r["chain"] for r in rows_c_div] == [r["chain"] for r in rows_c])

# 片段输入里若混入 doctype：in body 的 base process_doctype 只记错误、不插入。
parser_fdt = HTMLParser()
root_fdt = parser_fdt.parse_fragment(
    f"<!DOCTYPE html><!--{MARK}--><p>f</p>", container="body")
check("片段中的 doctype 不进入片段树",
      not any(r["kind"] == "doctype" for r in special_inventory(root_fdt)))
check("片段中的 doctype 触发 unexpected-doctype 且被丢弃",
      any(code == "unexpected-doctype" for _, code, _ in parser_fdt.errors),
      str(parser_fdt.errors))

# ---------------------------------------------------------------------------
hr("落点矩阵：同一条注释放在不同槽位时的插入阶段与父级（完整树入口）")
placement_cases = [
    ("P1 根前-位于 doctype 之前", f"<!--{MARK}--><!DOCTYPE html><html><body>x</body></html>"),
    ("P2 根前-位于 doctype 与 <html> 之间", f"<!DOCTYPE html><!--{MARK}--><html><body>x</body></html>"),
    ("P3 正文 <body> 内", f"<!DOCTYPE html><html><body><!--{MARK}-->x</body></html>"),
    ("P4 </body> 后、</html> 前", f"<!DOCTYPE html><html><body>x</body><!--{MARK}--></html>"),
    ("P5 根后-</html> 之后", f"<!DOCTYPE html><html><body>x</body></html><!--{MARK}-->"),
]
matrix_results = {}
for label, src in placement_cases:
    p = HTMLParser(True)
    tr = InsertionTracer(p)
    root = p.parse(src, full_tree=True)
    rows = special_inventory(root, marker=MARK)
    comment_rows = [row for row in rows if row["kind"] == "comment"]
    comment_events = [e for e in tr.events if e[0] == "comment" and e[3] == MARK]
    marker_row = comment_rows[0] if comment_rows else None
    chain = marker_row["chain"] if marker_row else None
    matrix_results[label] = (comment_events, chain, marker_row["sibling"] if marker_row else None)
    print(f"\n  {label}")
    print(f"    事件: {comment_events}")
    print(f"    MARK 注释兄弟序号: {matrix_results[label][2]}")
    print(f"    父级链: {' > '.join(chain) if chain else None}")
check("P1 注释父级=Document（InitialPhase）",
      matrix_results[placement_cases[0][0]][1] == ["DOCUMENT_ROOT", f"#comment({MARK!r})"])
check("P2 注释父级=Document（BeforeHtmlPhase），且位于 doctype 之后",
      matrix_results[placement_cases[1][0]][1] == ["DOCUMENT_ROOT", f"#comment({MARK!r})"]
      and matrix_results[placement_cases[1][0]][2] == "2/3")
check("P3 注释父级=body（InBodyPhase）",
      matrix_results[placement_cases[2][0]][1][-2:] == ["body", f"#comment({MARK!r})"])
check("P4 注释父级=html（AfterBodyPhase 显式挂 open_elements[0]）",
      matrix_results[placement_cases[3][0]][1][-2:] == ["html", f"#comment({MARK!r})"])
check("P5 注释父级=Document（AfterAfterBodyPhase）",
      matrix_results[placement_cases[4][0]][1] == ["DOCUMENT_ROOT", f"#comment({MARK!r})"])

# ---------------------------------------------------------------------------
hr("同一 parser 连续读取另一份文档：前一次返回的树仍可复核")
parser_r = HTMLParser(namespace_html_elements=True)
tree_doc1 = parser_r.parse(DOC, full_tree=True)
fp_before = fingerprint(tree_doc1)
inv_before = special_inventory(tree_doc1, marker=MARK)
root_doc2 = parser_r.parse(DOC2)
doc1_still_current = tree_doc1 is parser_r.tree.document._element
fp_after = fingerprint(tree_doc1)
inv_after = special_inventory(tree_doc1, marker=MARK)
inv_after_all = special_inventory(tree_doc1)
print(f"  第一次返回的完整树根 id: {id(tree_doc1)}")
print(f"  第二次解析后 parser.tree.document 是否仍是旧树: {tree_doc1 is parser_r.tree.document._element}")
print(f"  旧树指纹（契约渲染 sha256 前16位）解析前后: {fp_before} -> {fp_after}")
print("  第二次返回的默认根 tag:", repr(root_doc2.tag))
print("  第二份文档的特殊节点：")
rows_d2 = print_inventory(root_doc2, marker="SECOND-DOC-MARKER")
print("  复用后再复核第一次的树 D，其 MARK 节点仍为：")
for row in inv_after:
    print(f"    - {row['kind']} 链: {' > '.join(row['chain'])}")
check("复用后旧树指纹不变", fp_before == fp_after)
check("第二次解析 reset 新建 Document，旧返回根不再是 parser 当前 document",
      doc1_still_current is False and tree_doc1 is not parser_r.tree.document._element)
check("旧树 D 复用后仍含 3 条 MARK 注释 + 1 个 doctype",
      len([row for row in inv_after if row["kind"] == "comment"]) == 3
      and len([row for row in inv_after_all if row["kind"] == "doctype"]) == 1
      and len(inv_after_all) == 4)
check("第二次返回的根只含第二份文档的注释",
      len(rows_d2) == 1 and "SECOND-DOC-MARKER" in (rows_d2[0]["text"] or ""))

# ---------------------------------------------------------------------------
hr("旧文件只有“根输出”时的信息恢复实验")
old_root_plain = parse(DOC, namespace_html_elements=False)  # 朴素 HTML 方言根
old_plain_text = ET.tostring(old_root_plain, encoding="unicode")
tmp_dir = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
old_file = tmp_dir / "fb58642_old_root_only.html"
old_file.write_text(old_plain_text, encoding="utf-8")
print(f"  模拟旧根输出文件: {old_file}")
print("  文件内容（即当年仅保存 <html> 根序列化的产物）：")
for line in old_plain_text.splitlines():
    print("    | " + line)
recovered = parse(old_file)  # 按 Path 走文件名/路径入口
rec_rows = special_inventory(recovered)
print("  重新解析旧文件后返回根 tag:", repr(recovered.tag))
print("  重新解析后可达 doctype/comment：")
print_inventory(recovered)
rec_mark = [r for r in rec_rows if r["kind"] == "comment" and MARK in (r["text"] or "")]
check("旧根文件可恢复正文那条 MARK 注释（C2）", len(rec_mark) == 1)
check("旧根文件无法恢复 doctype", not any(r["kind"] == "doctype" for r in rec_rows))
check("旧根文件无法恢复根前/根后两条 MARK（它们不在 <html> 子树）",
      len(rec_mark) == 1)
structure_counts = {
    name: len(list(recovered.iter(f"{{{XHTML}}}{name}")))
    for name in ("h1", "p", "strong", "a")
}
check("旧根文件可恢复正文结构（h1/p/strong/a）",
      all(count > 0 for count in structure_counts.values()),
      str(structure_counts))

# 命名空间方言根（默认 namespace_html_elements=True 的 ET 产物）回读的差异提示。
old_ns_text = ET.tostring(parse(DOC), encoding="unicode")
reread_ns = parse(old_ns_text)
ns_rows = special_inventory(reread_ns, marker=MARK)
print("\n  对照：默认命名空间根的 ET 方言（html: 前缀 + xmlns）直接回读：")
print("    序列化片段:", old_ns_text[:160] + "...")
print("    回读默认根 tag:", repr(reread_ns.tag))
print("    MARK 注释仍可被找到，但其父级链变为：",
      [r["chain"] for r in ns_rows])

# ---------------------------------------------------------------------------
hr("契约感知 HTML 导出：同一批树用懂 doctype/注释节点的序列化路径生成的内容")
html_a = html_contract_serialize(root_a)
html_b = html_contract_serialize(root_b)
html_c = html_contract_serialize(root_c)
print("  A（默认 <html> 根）导出：")
for line in html_a.splitlines():
    print("    | " + line)
print("\n  B（完整 DOCUMENT_ROOT）导出：")
for line in html_b.splitlines():
    print("    | " + line)
print("\n  C（DOCUMENT_FRAGMENT）导出：")
for line in html_c.splitlines():
    print("    | " + line)
check("契约导出 B 还原出真实 doctype 声明且三条注释各就其位",
      html_b.startswith(f"<!-- {MARK} --><!DOCTYPE html>")
      and html_b.count(f"<!-- {MARK} -->") == 3
      and html_b.rstrip().endswith(f"<!-- {MARK} -->"),
      "首/尾/计数符合原文顺序")
check("契约导出 A 只含正文注释、无 doctype 与外层注释",
      html_a.count(f"<!-- {MARK} -->") == 1 and "<!DOCTYPE" not in html_a)
check("契约导出 C 是可独立使用的正文片段（无包裹根标签、无 doctype）",
      html_c.count(f"<!-- {MARK} -->") == 1
      and "DOCUMENT_FRAGMENT" not in html_c and "<!DOCTYPE" not in html_c)

# ---------------------------------------------------------------------------
hr("汇总")
passed = sum(1 for _, ok, _ in CHECKS if ok)
failed = [name for name, ok, _ in CHECKS if not ok]
for name, ok, detail in CHECKS:
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
print(f"\n{passed}/{len(CHECKS)} 项断言通过")
if failed:
    print("失败项:", failed)
    sys.exit(1)
print("全部观察与断言完成。")
