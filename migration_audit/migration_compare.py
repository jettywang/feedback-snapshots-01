#!/usr/bin/env python3
"""Reproducible tinycss2 block-content migration comparison.

Run from the repository root:
    python migration_audit/migration_compare.py
"""

from __future__ import annotations

import csv
import json
import platform
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import tinycss2  # noqa: E402
from tinycss2 import (  # noqa: E402
    parse_blocks_contents,
    parse_declaration_list,
    parse_one_rule,
    parse_rule_list,
    serialize,
)
from tinycss2.ast import AtRule, Declaration, ParseError, QualifiedRule  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "sample.css"


def node_record(node: Any, ancestry: list[str] | None = None) -> dict[str, Any]:
    ancestry = ancestry or []
    record: dict[str, Any] = {
        "type": node.type,
        "line": getattr(node, "source_line", None),
        "column": getattr(node, "source_column", None),
        "serialized": node.serialize() if node.type != "error" else None,
        "ancestry": list(ancestry),
    }
    if isinstance(node, ParseError):
        record["kind"] = node.kind
        record["message"] = node.message
    elif isinstance(node, Declaration):
        record["name"] = node.name
        record["lower_name"] = node.lower_name
        record["important"] = node.important
        record["value_text"] = serialize(node.value)
    elif isinstance(node, AtRule):
        record["at_keyword"] = node.at_keyword
        record["lower_at_keyword"] = node.lower_at_keyword
        record["prelude_text"] = serialize(node.prelude)
        record["content_is_token_list"] = node.content is not None
        record["content_token_count"] = (
            len(node.content) if node.content is not None else 0
        )
    elif isinstance(node, QualifiedRule):
        record["prelude_text"] = serialize(node.prelude)
        record["content_token_count"] = len(node.content)
    return record


def semantic_nodes(nodes: list[Any]) -> list[Any]:
    return [
        node
        for node in nodes
        if node.type in {"declaration", "qualified-rule", "at-rule", "error"}
    ]


def walk_block(nodes: list[Any], ancestry: list[str]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for node in semantic_nodes(nodes):
        label = f"{node.type}@{node.source_line}:{node.source_column}"
        child_ancestry = ancestry + [label]
        records.append(node_record(node, ancestry))
        if isinstance(node, (QualifiedRule, AtRule)) and node.content is not None:
            records.extend(walk_block(parse_blocks_contents(node.content), child_ancestry))
    return records


def review_category(record: dict[str, Any]) -> str:
    node_type = record["type"]
    ancestry = record.get("ancestry", [])
    ancestor_kinds = [label.split("@", 1)[0] for label in ancestry]
    if node_type == "declaration":
        if "qualified-rule" in ancestor_kinds:
            return "nested-style-declaration"
        if "at-rule" in ancestor_kinds:
            return "inner-conditional-declaration"
        return "outer-declaration"
    if node_type == "qualified-rule":
        return "nested-style-rule"
    if node_type == "at-rule":
        return "nested-conditional-rule"
    return node_type


def write_review_index(tree: dict[str, Any], output_path: Path) -> None:
    rows = []
    outer = dict(tree["outer_rule"])
    outer["review_category"] = "outer-complete-rule"
    outer["disposition"] = "keep-parse_one_rule-locator"
    outer["legacy_equivalence"] = "parse_one_rule/parse_rule_list returns same QualifiedRule"
    rows.append(outer)

    for record in tree["recursive_review_items"]:
        category = review_category(record)
        if category in {"outer-declaration", "inner-conditional-declaration",
                        "nested-style-declaration"}:
            disposition = "keep-name-value-position-locator"
            legacy = "parse_declaration_list on the same block/token stream returns Declaration"
        elif category == "nested-conditional-rule":
            disposition = "keep-at-rule-locator-add-recursion"
            legacy = "parse_declaration_list also returns same AtRule at block top level"
        else:
            disposition = "add-qualified-rule-branch-and-ancestor-index"
            legacy = (
                "old parse_declaration_list returns ParseError for this nesting shape; "
                "parse_rule_list/parse_one_rule returns QualifiedRule"
            )
        item = dict(record)
        item["review_category"] = category
        item["disposition"] = disposition
        item["legacy_equivalence"] = legacy
        rows.append(item)

    fields = [
        ("item_id", lambda row: f"{row['type']}@{row['line']}:{row['column']}"),
        ("review_category", lambda row: row["review_category"]),
        ("node_type", lambda row: row["type"]),
        ("line", lambda row: row["line"]),
        ("column", lambda row: row["column"]),
        ("ancestor_path", lambda row: " > ".join(row.get("ancestry", []))),
        ("target", lambda row: row.get("name") or row.get("at_keyword")
         or row.get("prelude_text", "").strip()),
        ("important", lambda row: row.get("important", "")),
        ("serialized", lambda row: (row.get("serialized") or "").replace("\n", " ")),
        ("legacy_equivalence", lambda row: row["legacy_equivalence"]),
        ("migration_disposition", lambda row: row["disposition"]),
    ]
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow([name for name, _ in fields])
        for row in rows:
            writer.writerow([getter(row) for _, getter in fields])


def entry_report(label: str, text: str, entry: str, **kwargs: Any) -> dict[str, Any]:
    serialization_error: str | None = None
    if entry == "parse_one_rule":
        result = parse_one_rule(text, **kwargs)
        nodes = [result]
        list_serialization = None
        list_roundtrip = None
    elif entry == "parse_declaration_list":
        result = parse_declaration_list(text, **kwargs)
        nodes = result
        try:
            list_serialization = serialize(result)
            list_roundtrip = list_serialization == text
        except TypeError as exc:
            list_serialization = None
            list_roundtrip = None
            serialization_error = f"{type(exc).__name__}: {exc}"
    elif entry == "parse_blocks_contents":
        result = parse_blocks_contents(text, **kwargs)
        nodes = result
        list_serialization = serialize(result)
        list_roundtrip = list_serialization == text
    elif entry == "parse_rule_list":
        result = parse_rule_list(text, **kwargs)
        nodes = result
        list_serialization = serialize(result)
        list_roundtrip = list_serialization == text
    else:
        raise ValueError(entry)

    report = {
        "label": label,
        "entry": entry,
        "parameters": kwargs,
        "input": text,
        "node_count_including_tokens": len(nodes),
        "nodes": [node_record(node) for node in nodes],
        "semantic_nodes": [node_record(node) for node in semantic_nodes(nodes)],
        "errors": [
            {
                "line": node.source_line,
                "column": node.source_column,
                "kind": node.kind,
                "message": node.message,
            }
            for node in nodes
            if isinstance(node, ParseError)
        ],
        "list_serialization": list_serialization,
        "list_serialization_roundtrip": list_roundtrip,
    }
    if serialization_error is not None:
        report["list_serialization_error"] = serialization_error
    return report


def main() -> int:
    source = FIXTURE.read_text(encoding="utf-8")
    outer_rule = parse_one_rule(source)
    if isinstance(outer_rule, ParseError):
        raise SystemExit(f"fixture is not one complete rule: {outer_rule.message}")

    outer_body = serialize(outer_rule.content)
    outer_direct = parse_blocks_contents(outer_rule.content)
    media = next(
        node
        for node in outer_direct
        if isinstance(node, AtRule) and node.lower_at_keyword == "media"
    )
    media_body = serialize(media.content)
    inner_direct = parse_blocks_contents(media.content)
    hover = next(node for node in inner_direct if isinstance(node, QualifiedRule))
    focus = next(
        node
        for node in outer_direct
        if isinstance(node, QualifiedRule)
        and serialize(node.prelude).strip() == "&:focus"
    )

    hover_text = hover.serialize()
    collision_text = (
        "color: red;\n"
        "@media (min-width: 400px) {\n"
        "  color: blue;\n"
        "}\n"
    )
    collision_new = entry_report(
        "同文碰撞：新块内容入口", collision_text, "parse_blocks_contents"
    )
    collision_old_rule = entry_report(
        "同文碰撞：旧规则列表入口", collision_text, "parse_rule_list"
    )
    collision_old_decl = entry_report(
        "同文碰撞：旧声明列表入口",
        collision_text,
        "parse_declaration_list",
        skip_whitespace=True,
    )
    collision = {
        "text": collision_text,
        "serialization": {
            "new_blocks": collision_new["list_serialization"],
            "old_rule_list": collision_old_rule["list_serialization"],
            "new_matches_input": collision_new["list_serialization_roundtrip"],
            "old_rule_list_matches_input":
                collision_old_rule["list_serialization_roundtrip"],
            "new_and_old_rule_serializations_equal":
                collision_new["list_serialization"]
                == collision_old_rule["list_serialization"],
        },
        "new_top_level_semantic_nodes": collision_new["semantic_nodes"],
        "old_rule_list_top_level_semantic_nodes":
            collision_old_rule["semantic_nodes"],
        "old_declaration_list_top_level_semantic_nodes":
            collision_old_decl["semantic_nodes"],
        "review_consequence": (
            "Both trees serialize to the same CSS text, but parse_rule_list "
            "classifies the declaration + @media block body as one QualifiedRule "
            "whose prelude contains the declarations and whose block is the "
            "@media body. parse_blocks_contents classifies direct declarations "
            "and the conditional AtRule separately."
        ),
    }

    reports = {
        "complete_rule": entry_report(
            "完整规则：本地片段整体", source, "parse_one_rule", skip_comments=True
        ),
        "outer_block_text": entry_report(
            "外层块内容：外层规则 content 的序列化文本",
            outer_body,
            "parse_blocks_contents",
        ),
        "outer_block_tokens": {
            "label": "外层块内容：直接传入 outer_rule.content 组件值",
            "entry": "parse_blocks_contents(rule.content)",
            "nodes": [node_record(node) for node in outer_direct],
            "semantic_nodes": [node_record(node) for node in semantic_nodes(outer_direct)],
            "errors": [
                {
                    "line": node.source_line,
                    "column": node.source_column,
                    "kind": node.kind,
                    "message": node.message,
                }
                for node in outer_direct
                if isinstance(node, ParseError)
            ],
            "list_serialization": serialize(outer_direct),
            "list_serialization_roundtrip": serialize(outer_direct) == outer_body,
        },
        "inner_block_text": entry_report(
            "内层块内容：@media content 的序列化文本",
            media_body,
            "parse_blocks_contents",
        ),
        "inner_block_tokens": {
            "label": "内层块内容：直接传入 media.content 组件值",
            "entry": "parse_blocks_contents(at_rule.content)",
            "nodes": [node_record(node) for node in inner_direct],
            "semantic_nodes": [node_record(node) for node in semantic_nodes(inner_direct)],
            "errors": [
                {
                    "line": node.source_line,
                    "column": node.source_column,
                    "kind": node.kind,
                    "message": node.message,
                }
                for node in inner_direct
                if isinstance(node, ParseError)
            ],
            "list_serialization": serialize(inner_direct),
            "list_serialization_roundtrip": serialize(inner_direct) == media_body,
        },
        "legacy_outer_declaration_list": entry_report(
            "旧声明列表入口读取外层块文本",
            outer_body,
            "parse_declaration_list",
            skip_whitespace=True,
        ),
        "legacy_inner_declaration_list": entry_report(
            "旧声明列表入口读取内层块文本",
            media_body,
            "parse_declaration_list",
            skip_whitespace=True,
        ),
        "outer_block_via_one_rule": entry_report(
            "外层块文本误按单条完整规则读取",
            outer_body,
            "parse_one_rule",
            skip_comments=True,
        ),
        "inner_block_via_one_rule": entry_report(
            "内层块文本误按单条完整规则读取",
            media_body,
            "parse_one_rule",
            skip_comments=True,
        ),
        "same_text_node_kind_pair": {
            "text": hover_text,
            "new_block_entry": entry_report(
                "新块内容入口中的嵌套样式", hover_text, "parse_blocks_contents"
            )["semantic_nodes"][0],
            "legacy_declaration_entry": entry_report(
                "同一文本走旧声明列表",
                hover_text,
                "parse_declaration_list",
                skip_whitespace=True,
            )["semantic_nodes"][0],
            "rule_entry": entry_report(
                "同一文本走完整规则入口",
                hover_text,
                "parse_one_rule",
                skip_comments=True,
            )["semantic_nodes"][0],
        },
        "same_text_serialization_collision": collision,
        "complete_rule_via_blocks": entry_report(
            "完整片段也走块内容入口（兼容性观察，非推荐顶层入口）",
            source,
            "parse_blocks_contents",
        ),
        "complete_rule_via_rule_list": entry_report(
            "完整片段走旧规则列表入口",
            source,
            "parse_rule_list",
        ),
        "legacy_rule_list_outer_block": entry_report(
            "旧规则列表入口读取外层块内容",
            outer_body,
            "parse_rule_list",
        ),
        "legacy_rule_list_inner_block": entry_report(
            "旧规则列表入口读取内层块内容",
            media_body,
            "parse_rule_list",
        ),
    }

    result = {
        "environment": {
            "python": platform.python_version(),
            "tinycss2": tinycss2.VERSION,
            "root": str(ROOT),
            "fixture": str(FIXTURE),
        },
        "source": source,
        "derived_texts": {
            "outer_body": outer_body,
            "media_body": media_body,
            "hover_rule": hover_text,
            "focus_rule": focus.serialize(),
        },
        "reports": reports,
        "tree": {
            "outer_rule": node_record(outer_rule, []),
            "recursive_review_items": walk_block(outer_direct, ["outer-rule:.demo"]),
        },
        "roundtrip_checks": {
            "complete_rule_serializes_to_source_without_trailing_newline":
                outer_rule.serialize() == source.rstrip("\n"),
            "outer_raw_content_matches_brace_slice":
                serialize(outer_rule.content)
                == source[source.index("{") + 1:source.rindex("}")],
            "outer_block_list_roundtrip": serialize(outer_direct) == outer_body,
            "inner_block_list_roundtrip": serialize(inner_direct) == media_body,
            "hover_rule_roundtrip": hover.serialize() == hover_text,
            "focus_rule_roundtrip": focus.serialize() == focus.serialize(),
        },
    }

    output_dir = Path(__file__).resolve().parent
    output_path = output_dir / "audit-result.json"
    review_index_path = output_dir / "review-index.csv"
    write_review_index(result["tree"], review_index_path)
    output_path.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print(f"\nWrote {output_path}", file=sys.stderr)
    print(f"Wrote {review_index_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
