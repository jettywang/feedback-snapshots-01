"""用 tinycss2 解析 ``@import`` 并保留本来的规则位置。

位置信息来自 tinycss2 AST/Token 节点的 ``source_line`` / ``source_column``
（1 基，指向规则起始的 ``@``），并辅以从原始源码切出的规则原文，因此报告
里的每条导入都能回到它在主样式中的真实规则位置，而不是只留下一个字符串。

tinycss2 在样式表顶层把 ``@import`` 解析为 ``AtRule`` 节点；而在
``@media`` / 样式规则块内部，块内容按组件值 token 流解析，``@import``
表现为 ``AtKeywordToken`` 开头的一段 token 序列。本模块两条路径都覆盖，
并递归进入嵌套块。
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import tinycss2
from tinycss2 import serialize
from tinycss2.bytes import decode_stylesheet_bytes


@dataclass(frozen=True)
class ImportOccurrence:
    """一条 ``@import`` 规则及其在原样式表中的定位信息。"""

    occurrence_id: str
    main_stylesheet: str
    rule_path: str
    top_level_index: int | None
    line: int
    column: int
    url_line: int | None
    url_column: int | None
    import_url: str | None
    url_syntax: str | None
    prelude_suffix: str
    parent_chain: list[str]
    rule_text: str
    serialized_rule: str
    parse_error: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _slug(text: str) -> str:
    return "".join(ch if ch.isalnum() else "-" for ch in text).strip("-").upper()


def _offset_at(text: str, line: int, column: int) -> int:
    """把 1 基行/列换算成字符偏移（按行保留换行符计算）。"""
    lines = text.splitlines(keepends=True)
    offset = sum(len(line_text) for line_text in lines[: line - 1])
    return offset + max(column - 1, 0)


def _slice_import_statement(text: str, start_offset: int) -> str:
    """截取从 ``@`` 开始到语句结束 ``;`` 的原始导入文本。

    扫描时尊重字符串与 CSS 注释，避免把字符串里的分号误判为语句结束。
    """
    length = len(text)
    index = start_offset
    state = "normal"
    while index < length:
        char = text[index]
        if state == "normal":
            if char in ("'", '"'):
                state = char
            elif text.startswith("/*", index):
                end = text.find("*/", index + 2)
                index = length if end == -1 else end + 2
                continue
            elif char == ";":
                return text[start_offset : index + 1].strip()
        elif state in ("'", '"'):
            if char == "\\":
                index += 2
                continue
            if char == state:
                state = "normal"
        index += 1
    return text[start_offset:].strip()


def _target_from_tokens(
    tokens: list[Any],
) -> tuple[Any | None, list[Any], str | None]:
    """从 prelude token 序列中找导入目标。

    支持三种写法：``@import "x.css"``（StringToken）、
    ``@import url(x.css)``（URLToken）、``@import url("x.css")``
    （name 为 url 的 FunctionBlock，参数里是 StringToken）。
    返回 ``(目标 token, 目标之后的 prelude 节点, 语法类型)``。
    """
    for position, token in enumerate(tokens):
        if token.type == "url":
            return token, tokens[position + 1 :], "url"
    for position, token in enumerate(tokens):
        if token.type == "string":
            return token, tokens[position + 1 :], "string"
    for position, token in enumerate(tokens):
        if token.type == "function" and getattr(token, "lower_name", "").lower() == "url":
            for argument in getattr(token, "arguments", []):
                if argument.type in ("string", "url"):
                    return argument, tokens[position + 1 :], "url"
    meaningful = [token for token in tokens if token.type not in ("whitespace", "comment")]
    return (meaningful[0] if meaningful else None), [], None


def _make_occurrence(
    *,
    at_token: Any,
    prelude_tokens: list[Any],
    full_tokens: list[Any],
    css_text: str,
    main_rel: str,
    rule_path: str,
    top_level_index: int | None,
    sequence: int,
    parent_chain: list[str],
) -> ImportOccurrence:
    target, suffix_nodes, target_syntax = _target_from_tokens(prelude_tokens)
    import_url: str | None = None
    url_syntax: str | None = None
    url_line = url_column = None
    parse_error: str | None = None
    if target is not None and target.type in ("string", "url"):
        import_url = target.value
        url_syntax = target_syntax or target.type
        url_line = getattr(target, "source_line", None)
        url_column = getattr(target, "source_column", None)
    elif target is not None:
        parse_error = f"导入目标不是字符串或 url()，而是 {target.type}"
    else:
        parse_error = "未找到导入目标 token"

    start_offset = _offset_at(css_text, at_token.source_line, at_token.source_column)
    rule_text = _slice_import_statement(css_text, start_offset)
    occurrence_id = (
        f"IMP-{_slug(main_rel)}-L{at_token.source_line:03d}-{sequence:02d}"
    )
    return ImportOccurrence(
        occurrence_id=occurrence_id,
        main_stylesheet=main_rel,
        rule_path=rule_path,
        top_level_index=top_level_index,
        line=at_token.source_line,
        column=at_token.source_column,
        url_line=url_line,
        url_column=url_column,
        import_url=import_url,
        url_syntax=url_syntax,
        prelude_suffix=serialize(suffix_nodes).strip(),
        parent_chain=list(parent_chain),
        rule_text=rule_text,
        serialized_rule=serialize(full_tokens),
        parse_error=parse_error,
    )


def _is_import_at_keyword(token: Any) -> bool:
    return (
        getattr(token, "type", None) == "at-keyword"
        and getattr(token, "lower_value", None) == "import"
    )


def _scan_token_stream(
    tokens: list[Any],
    *,
    css_text: str,
    main_rel: str,
    path_prefix: str,
    parent_chain: list[str],
    top_level_index: int | None,
    occurrences: list[ImportOccurrence],
    sequence: list[int],
) -> None:
    """扫描块内组件值 token 流，提取 ``@import`` 序列并递归进入嵌套块。"""
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if _is_import_at_keyword(token):
            end = index + 1
            while end < len(tokens):
                if tokens[end].type == "literal" and getattr(tokens[end], "value", None) == ";":
                    end += 1
                    break
                end += 1
            full_slice = tokens[index:end]
            prelude_slice = full_slice[1:-1] if full_slice[-1].type == "literal" else full_slice[1:]
            sequence[0] += 1
            occurrences.append(
                _make_occurrence(
                    at_token=token,
                    prelude_tokens=prelude_slice,
                    full_tokens=full_slice,
                    css_text=css_text,
                    main_rel=main_rel,
                    rule_path=f"{path_prefix}[{index}]",
                    top_level_index=top_level_index,
                    sequence=sequence[0],
                    parent_chain=parent_chain,
                )
            )
            index = end
            continue
        block_content = getattr(token, "content", None)
        if isinstance(block_content, list):
            _scan_token_stream(
                block_content,
                css_text=css_text,
                main_rel=main_rel,
                path_prefix=f"{path_prefix}[{index}].content",
                parent_chain=parent_chain,
                top_level_index=top_level_index,
                occurrences=occurrences,
                sequence=sequence,
            )
        index += 1


def _collect_imports(css_text: str, main_rel: str) -> list[ImportOccurrence]:
    rules = tinycss2.parse_stylesheet(
        css_text, skip_comments=True, skip_whitespace=True
    )
    occurrences: list[ImportOccurrence] = []
    sequence = [0]

    for top_index, node in enumerate(rules):
        rule_path = f"rules[{top_index}]"
        if node.type == "at-rule" and node.lower_at_keyword == "import":
            sequence[0] += 1
            occurrences.append(
                _make_occurrence(
                    at_token=node,
                    prelude_tokens=node.prelude,
                    full_tokens=[node],
                    css_text=css_text,
                    main_rel=main_rel,
                    rule_path=rule_path,
                    top_level_index=top_index,
                    sequence=sequence[0],
                    parent_chain=[],
                )
            )
        elif node.type == "at-rule" and getattr(node, "content", None) is not None:
            header = f"@{node.lower_at_keyword} {serialize(node.prelude).strip()}".strip()
            _scan_token_stream(
                node.content,
                css_text=css_text,
                main_rel=main_rel,
                path_prefix=f"{rule_path}.content",
                parent_chain=[header],
                top_level_index=top_index,
                occurrences=occurrences,
                sequence=sequence,
            )
        elif node.type == "qualified-rule":
            selector = serialize(node.prelude).strip()
            _scan_token_stream(
                node.content,
                css_text=css_text,
                main_rel=main_rel,
                path_prefix=f"{rule_path}.content",
                parent_chain=[selector],
                top_level_index=top_index,
                occurrences=occurrences,
                sequence=sequence,
            )
    return occurrences


def extract_imports(css_text: str, main_stylesheet: str) -> list[ImportOccurrence]:
    """解析一段 CSS 文本，返回其中全部 ``@import``（含块内嵌套的）。"""
    return _collect_imports(css_text, main_stylesheet)


def extract_imports_from_bytes(
    css_bytes: bytes, main_stylesheet: str
) -> tuple[list[ImportOccurrence], str]:
    """按 CSS 编码规则解码字节后解析，返回导入列表与实际使用的编码名。"""
    css_text, encoding = decode_stylesheet_bytes(css_bytes)
    return extract_imports(css_text, main_stylesheet), getattr(encoding, "name", "utf-8")
