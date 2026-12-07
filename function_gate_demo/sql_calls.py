from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class FunctionCall:
    """A single ``name(...)`` invocation found inside a SQL statement."""

    name: str
    arity: int
    position: int


def _scan_tokens(sql: str) -> list[tuple[str, str, int]]:
    """Return ``(kind, text, start)`` tokens without mutating any state."""
    tokens: list[tuple[str, str, int]] = []
    length = len(sql)
    i = 0
    while i < length:
        char = sql[i]
        if char in " \t\r\n\f\v":
            i += 1
            continue
        if char == "-" and i + 1 < length and sql[i + 1] == "-":
            end = sql.find("\n", i)
            i = length if end == -1 else end + 1
            continue
        if char == "/" and i + 1 < length and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            i = length if end == -1 else end + 2
            continue
        if char in "'\"`":
            quote = char
            start = i
            i += 1
            while i < length:
                if sql[i] == quote:
                    if i + 1 < length and sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            tokens.append(("string", sql[start:i], start))
            continue
        if char.isdigit() or (char == "."):
            start = i
            i += 1
            while i < length and (sql[i].isalnum() or sql[i] in ".eE+-_"):
                i += 1
            tokens.append(("number", sql[start:i], start))
            continue
        if char.isalpha() or char == "_":
            start = i
            i += 1
            while i < length and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            tokens.append(("word", sql[start:i], start))
            continue
        tokens.append(("punct", char, i))
        i += 1
    return tokens


def find_function_calls(sql: str) -> list[FunctionCall]:
    """Find every managed-style ``name(...)`` call and its true argument count.

    Only bare identifiers immediately followed by ``(`` are treated as function
    calls, so strings, numbers, keywords and punctuation never match. Nested
    calls are counted independently; commas nested inside parentheses do not
    inflate an outer call's arity.
    """
    tokens = _scan_tokens(sql)
    calls: list[FunctionCall] = []
    for index, (kind, text, position) in enumerate(tokens):
        if kind != "word":
            continue
        if index + 1 >= len(tokens) or tokens[index + 1][:2] != ("punct", "("):
            continue
        depth = 0
        args = 0
        saw_token = False
        for inner in tokens[index + 2:]:
            inner_kind, inner_text, _ = inner
            if inner_kind == "punct" and inner_text == "(":
                depth += 1
                continue
            if inner_kind == "punct" and inner_text == ")":
                if depth == 0:
                    break
                depth -= 1
                continue
            if inner_kind == "punct" and inner_text == "," and depth == 0:
                args += 1
                continue
            if depth == 0:
                saw_token = True
        arity = args + 1 if saw_token else 0
        calls.append(FunctionCall(name=text.lower(), arity=arity, position=position))
    return calls
