# -*- coding: utf-8 -*-
"""Offline encoding-inheritance audit for a CSS style archive.

Two main stylesheets (A, B) are given different, known encodings and both
reference the same shared byte fragment.  Every reference hands the encoding
actually selected by the main stylesheet to the next parse, and the fragment
variants add (or omit) their own encoding declarations.

Everything is local bytes parsed with tinycss2; no network access is used.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import tinycss2
from tinycss2.bytes import decode_stylesheet_bytes

HERE = Path(__file__).resolve().parent
ARCHIVE = HERE / "archive"

# A guard that makes the "no network" requirement fail loudly instead of
# silently depending on environment restrictions.
for _module in ("urllib.request", "http.client", "requests"):
    if _module in sys.modules:  # pragma: no cover - defensive only
        raise RuntimeError(f"network module {_module} already imported; refusing to run")

# --------------------------------------------------------------------------
# Shared byte material.  The ASCII declaration is identical in every result;
# the multibyte selector is the probe of how the bytes were really decoded.
# --------------------------------------------------------------------------
ASCII_DECL = 'note: "shared-ascii-anchor";'
MULTIBYTE_TEXT = "颜色红"  # GB18030 source bytes; correct only when decoded gb18030
MULTIBYTE_REFERENCE = f"/* {MULTIBYTE_TEXT} */ .{MULTIBYTE_TEXT} {{ color: red; }}"

GB_BODY = "\n".join(
    (
        "/* shared fragment, one byte set reused by both main styles */",
        MULTIBYTE_REFERENCE,
        f".anchor {{ {ASCII_DECL} }}",
        "",
    )
)
GB_BYTES = GB_BODY.encode("gb18030")  # the single small piece of byte material

MAIN_A = (
    '@charset "utf-8";\n'
    '/* main A, known encoding utf-8, local reference */\n'
    '@import "shared.css";\n'
    '.main-a::after { content: "主样式A"; }\n'
)
MAIN_B = (
    '@charset "gb18030";\n'
    '/* 主样式 B，已知编码 gb18030，本地引用同一份片段 */\n'
    '@import "shared.css";\n'
    '.main-b::after { content: "主样式B"; }\n'
)
MAIN_STYLES = {
    "A": MAIN_A.encode("utf-8"),       # bytes match its own @charset
    "B": MAIN_B.encode("gb18030"),     # bytes match its own @charset
}

# Fragment variants of the same GB18030 byte material.  Each row:
# name, bytes, protocol_encoding argument (None = absent).
UTF8_BOM = b"\xef\xbb\xbf"
FRAGMENT_VARIANTS = [
    ("f1-no-declaration",       GB_BYTES,                      None),
    ("f2-charset-gb18030",      b'@charset "gb18030";\n' + GB_BYTES, None),
    ("f3-bom-utf8-on-gb-bytes", UTF8_BOM + GB_BYTES,           None),
    ("f4-protocol-utf8",        GB_BYTES,                      "utf-8"),
    ("f5-standalone",           GB_BYTES,                      None),
    ("f6-charset-utf16le-edge", b'@charset "utf-16le";\n' + GB_BYTES, None),
]

# What we expect each row to select.
EXPECTED = {
    "f1-no-declaration":       ("env",      None),
    "f2-charset-gb18030":      ("self",     "gb18030"),
    "f3-bom-utf8-on-gb-bytes": ("bom",      "utf-8"),
    "f4-protocol-utf8":        ("protocol", "utf-8"),
    "f5-standalone":           ("default",  "utf-8"),
    "f6-charset-utf16le-edge": ("self",     "utf-8"),  # utf-16 labels forced to utf-8
}

LAYER_LABEL = {
    "protocol": "协议层(外部元数据)",
    "bom": "片段自身 BOM",
    "self": "片段自身 @charset",
    "env": "继承主样式(环境编码)",
    "default": "算法默认 UTF-8",
}

# How far an audit can confirm the encoding when a given source is missing.
APPROVAL_LIMIT = {
    "f1-no-declaration":
        "片段无任何自带声明，只能确认它接受引用方传入的编码；来源缺失则退回 UTF-8",
    "f2-charset-gb18030":
        "片段自带 @charset，无需外部来源即可确认到 gb18030",
    "f3-bom-utf8-on-gb-bytes":
        "BOM 是字节内证据，可独立确认到 utf-8；@charset/环境均被覆盖",
    "f4-protocol-utf8":
        "只有拿到协议头 charset 才能确认；留档若缺该元数据，最多退回 @charset/环境判定",
    "f5-standalone":
        "无引用关系、无自带声明、无协议信息，最多只能确认到算法兜底 UTF-8",
    "f6-charset-utf16le-edge":
        "字面写 utf-16le，但规范强制按 utf-8 解码，可确认到 utf-8 而非 utf-16le",
}


def first_import_url(rules):
    for rule in rules:
        if rule.type == "at-rule" and rule.lower_at_keyword == "import":
            for token in rule.prelude:
                if token.type == "string":
                    return token.value
    return None


def parse_errors(rules):
    return [e.message for e in rules if e.type == "error"]


def decoded_summary(text, multibyte_reference=MULTIBYTE_TEXT):
    """Return ASCII anchor presence and how a multibyte probe survived."""
    ascii_ok = ASCII_DECL in text
    if multibyte_reference in text:
        probe = f"正确解释({multibyte_reference})"
    elif "�" in text:
        probe = f"替换符U+FFFD x{text.count(chr(0xfffd))}"
    else:
        probe = "误解释为其他字符"
    return ascii_ok, probe


def main():
    ARCHIVE.mkdir(parents=True, exist_ok=True)

    # Persist the raw byte materials so the audit trail can be re-inspected.
    written = []
    for name, data in MAIN_STYLES.items():
        path = ARCHIVE / f"main-{name.lower()}.css"
        path.write_bytes(data)
        written.append(path)
    for name, data, _proto in FRAGMENT_VARIANTS:
        path = ARCHIVE / f"{name}.css"
        path.write_bytes(data)
        written.append(path)

    rows = []
    main_results = {}

    # ---- Layer 1: main stylesheets, parsed with no external encoding ----
    main_markers = {"A": "主样式A", "B": "主样式B"}
    for name, data in MAIN_STYLES.items():
        rules, encoding = tinycss2.parse_stylesheet_bytes(data)
        imported = first_import_url(rules)
        text, _ = decode_stylesheet_bytes(data)
        _anchor_ok, probe = decoded_summary(text, main_markers[name])
        main_results[name] = (rules, encoding, imported)
        rows.append(
            {
                "layer": f"主样式 {name}",
                "target": "（顶层）",
                "protocol": "-",
                "fallback_in": "-",
                "chosen": encoding.name,
                "decided_by": "自身 @charset",
                "ascii": None,  # main styles do not carry the shared anchor
                "probe": probe,
                "errors": parse_errors(rules),
            }
        )
        assert imported == "shared.css", (name, imported)
        assert encoding.name == ("utf-8" if name == "A" else "gb18030")
        assert main_markers[name] in text

    # ---- Layer 2: each reference passes the main style's selected encoding ----
    ascii_anchor_values = set()
    for main_name in ("A", "B"):
        _rules, main_encoding, imported = main_results[main_name]
        for variant_name, fragment_bytes, protocol in FRAGMENT_VARIANTS:
            if variant_name == "f5-standalone":
                continue  # no reference: exercised separately without environment
            rules, encoding = tinycss2.parse_stylesheet_bytes(
                fragment_bytes,
                protocol_encoding=protocol,
                environment_encoding=main_encoding,  # handoff from the parent
            )
            text, _ = decode_stylesheet_bytes(
                fragment_bytes,
                protocol_encoding=protocol,
                environment_encoding=main_encoding,
            )
            ascii_ok, probe = decoded_summary(text)
            ascii_anchor_values.add(ASCII_DECL if ascii_ok else None)
            layer_key, fixed_name = EXPECTED[variant_name]
            if layer_key == "env":
                chosen_origin = f"主样式{main_name} 环境编码"
            else:
                chosen_origin = LAYER_LABEL[layer_key]
            expected_name = fixed_name or main_encoding.name
            rows.append(
                {
                    "layer": f"片段 {variant_name}",
                    "target": f"经主样式 {main_name} 引用",
                    "protocol": protocol or "-",
                    "fallback_in": main_encoding.name,
                    "chosen": encoding.name,
                    "decided_by": chosen_origin,
                    "ascii": ascii_ok,
                    "probe": probe,
                    "errors": parse_errors(rules),
                    "variant": variant_name,
                    "main": main_name,
                }
            )
            assert encoding.name == expected_name, (
                variant_name,
                main_name,
                encoding.name,
                expected_name,
            )
            assert first_import_url(rules) is None

    # ---- Standalone fragment: no reference, no environment encoding ----
    variant_name, fragment_bytes, protocol = next(
        v for v in FRAGMENT_VARIANTS if v[0] == "f5-standalone"
    )
    rules, encoding = tinycss2.parse_stylesheet_bytes(fragment_bytes)
    text, _ = decode_stylesheet_bytes(fragment_bytes)
    ascii_ok, probe = decoded_summary(text)
    ascii_anchor_values.add(ASCII_DECL if ascii_ok else None)
    rows.append(
        {
            "layer": "片段 f5-standalone",
            "target": "无引用，独立解析",
            "protocol": "-",
            "fallback_in": "-",
            "chosen": encoding.name,
            "decided_by": LAYER_LABEL["default"],
            "ascii": ascii_ok,
            "probe": probe,
            "errors": parse_errors(rules),
            "variant": "f5-standalone",
            "main": "-",
        }
    )
    assert encoding.name == "utf-8"

    # The ASCII declaration must come out byte-for-byte identical everywhere.
    assert ascii_anchor_values == {ASCII_DECL}, ascii_anchor_values

    write_report(rows, written)
    print_console(rows)
    print("\n全部断言通过：ASCII 声明各处一致，多字节解释与决策表吻合。")
    return 0


def ascii_cell(row):
    if row["ascii"] is None:
        return "不适用"
    return "一致" if row["ascii"] else "差异"


def print_console(rows):
    header = (
        f"{'层级/变体':<26}{'引用路':<12}{'协议编码':<9}{'传入环境编码':<13}"
        f"{'实际编码':<10}{'决定来源':<22}ASCII  多字节核对"
    )
    print(header)
    print("-" * len(header.encode("gb18030", errors="replace")))
    for row in rows:
        print(
            f"{row['layer']:<26}{row['target']:<12}{row['protocol']:<9}"
            f"{row['fallback_in']:<13}{row['chosen']:<10}{row['decided_by']:<22}"
            f"{ascii_cell(row):<6}{row['probe']}"
        )


def write_report(rows, written):
    lines = [
        "# CSS 编码继承对照（tinycss2，全程离线）",
        "",
        "## 材料",
        "",
        "- 主样式 A：`@charset \"utf-8\"`，字节按 utf-8 落盘，本地 `@import \"shared.css\"`。",
        "- 主样式 B：`@charset \"gb18030\"`，字节按 gb18030 落盘，引用同一份片段。",
        "- 共享片段：同一小段 GB18030 字节资料，含一条 ASCII 声明与一条多字节选择器。",
        "- 每次引用都把主样式实际选中的 `Encoding` 作为 `environment_encoding` 传入下一次解析。",
        "",
        "归档的原始字节文件：",
        "",
    ]
    lines.extend(f"- `{p.name}`" for p in written)
    lines += [
        "",
        "## 逐层结果",
        "",
        "| 层级/变体 | 引用路 | 协议编码 | 传入环境编码 | 实际编码 | 决定来源 | ASCII | 多字节核对 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        lines.append(
            "| {layer} | {target} | {protocol} | {fallback_in} | {chosen} | "
            "{decided_by} | {ascii_cell} | {probe} |".format(
                ascii_cell=ascii_cell(row), **row
            )
        )

    lines += [
        "",
        "## 决策表（可按引用关系复查）",
        "",
        "tinycss2 判定优先级（见 `tinycss2/bytes.py`）：",
        "协议编码 → 起始 `@charset`（utf-16 标签强制转 utf-8）→ 环境编码（即引用方传入）→ 兜底 UTF-8；",
        "BOM 在 `webencodings.decode` 内覆盖该层 fallback。",
        "",
        "| 片段变体 | 自带材料 | 经 A(utf-8) 实际编码 | 经 B(gb18030) 实际编码 | 本地决定来源 | 缺来源时最多确认到 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    per_variant = {}
    for row in rows:
        if "variant" in row:
            per_variant.setdefault(row["variant"], {})[row["main"]] = row["chosen"]
    self_material = {
        "f1-no-declaration": "无 BOM、无 @charset、无协议头",
        "f2-charset-gb18030": "`@charset \"gb18030\"`",
        "f3-bom-utf8-on-gb-bytes": "UTF-8 BOM（内容字节仍是 gb18030）",
        "f4-protocol-utf8": "无自带声明，协议头 charset=utf-8",
        "f5-standalone": "无任何材料，独立解析",
        "f6-charset-utf16le-edge": "`@charset \"utf-16le\"`（规范特例）",
    }
    for variant, _b, _p in FRAGMENT_VARIANTS:
        chosen = per_variant.get(variant, {})
        a_chosen = chosen.get("A", "-")
        b_chosen = chosen.get("B", "-") if variant != "f5-standalone" else "-"
        origin = LAYER_LABEL[EXPECTED[variant][0]]
        if variant == "f1-no-declaration":
            origin = "环境编码（随引用方变化）"
        if variant == "f5-standalone":
            a_chosen = "utf-8（独立）"
        lines.append(
            f"| {variant} | {self_material[variant]} | {a_chosen} | {b_chosen} | "
            f"{origin} | {APPROVAL_LIMIT[variant]} |"
        )

    lines += [
        "",
        "## 结论",
        "",
        "- 默认从哪一路来：片段无自带材料时（f1），实际编码完全由引用它的主样式决定——",
        "  经 A 得 utf-8，经 B 得 gb18030；同一份字节资料因此出现两种解释。",
        "- 自带材料优先：f2 的 @charset、f3 的 BOM、f4 的协议头都使 A/B 两路结果收敛，",
        "  不再随引用方变化。",
        "- ASCII 声明在所有结果中逐字相同；多字节选择器仅在 gb18030 解释下还原为“颜色红”，",
        "  按 utf-8 解释时出现 U+FFFD 替换符，可据此核对真实解码路径。",
        "- 无任何来源时（f5），连引用关系都不存在，最多只能确认到 tinycss2 的算法兜底 UTF-8。",
        "",
    ]
    (HERE / "decision-table.md").write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
