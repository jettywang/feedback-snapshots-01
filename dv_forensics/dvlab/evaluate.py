"""针对逐格展开后的具体公式做最小独立求值。

只支持诊断中出现的公式子集：数字常量、A1 格引用（日期以 Excel 序列号参与
运算）、``+ - * /``、比较运算符、括号、``AND/OR/NOT``。不调用任何电子表格
引擎；用途是把“坐标绑定模型”的结论再用真实单元格值复核一遍。
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional

_TOKEN_RE = re.compile(
    r"\s*("
    r"(?P<num>\d+(?:\.\d+)?)"
    r"|(?P<ref>\$?[A-Z]{1,3}\$?[1-9][0-9]*)"
    r"|(?P<op><=|>=|<>|==|=|<|>|\+|-|\*|/|\(|\)|,)"
    r"|(?P<func>[A-Za-z_][A-Za-z0-9_.]*)"
    r")"
)


class EvalError(ValueError):
    pass


class _Parser:
    def __init__(self, formula: str, lookup: Callable[[str], Any]):
        self.tokens: List[tuple] = []
        pos = 0
        while pos < len(formula):
            m = _TOKEN_RE.match(formula, pos)
            if not m:
                if formula[pos].isspace():
                    pos += 1
                    continue
                raise EvalError(f"无法解析公式位置 {pos}: {formula[pos:]!r}")
            kind = (
                "num" if m.group("num") is not None
                else "ref" if m.group("ref") is not None
                else "op" if m.group("op") is not None
                else "func" if m.group("func") is not None
                else ""
            )
            text = m.group(0).strip()
            if kind == "op" and text == "==":
                text = "="
            self.tokens.append((kind, text))
            pos = m.end()
        self.i = 0
        self.lookup = lookup

    def peek(self) -> Optional[tuple]:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def next(self) -> tuple:
        tok = self.peek()
        if tok is None:
            raise EvalError("公式意外结束")
        self.i += 1
        return tok

    def parse(self) -> Any:
        value = self.parse_comparison()
        if self.peek() is not None:
            raise EvalError(f"公式有未消费 token: {self.peek()}")
        return value

    def parse_comparison(self) -> Any:
        left = self.parse_additive()
        tok = self.peek()
        if tok and tok[0] == "op" and tok[1] in ("=", "<>", "<", ">", "<=", ">="):
            self.next()
            right = self.parse_additive()
            op = tok[1]
            if op == "=":
                return _truthy(left) == _truthy(right) if isinstance(left, bool) or isinstance(right, bool) else float(left) == float(right)
            if op == "<>":
                return not (float(left) == float(right))
            if op == "<":
                return float(left) < float(right)
            if op == ">":
                return float(left) > float(right)
            if op == "<=":
                return float(left) <= float(right)
            if op == ">=":
                return float(left) >= float(right)
        return left

    def parse_additive(self) -> Any:
        value = self.parse_multiplicative()
        while True:
            tok = self.peek()
            if tok and tok[0] == "op" and tok[1] in ("+", "-"):
                self.next()
                rhs = self.parse_multiplicative()
                value = float(value) + float(rhs) if tok[1] == "+" else float(value) - float(rhs)
            else:
                return value

    def parse_multiplicative(self) -> Any:
        value = self.parse_unary()
        while True:
            tok = self.peek()
            if tok and tok[0] == "op" and tok[1] in ("*", "/"):
                self.next()
                rhs = self.parse_unary()
                if tok[1] == "*":
                    value = float(value) * float(rhs)
                else:
                    if float(rhs) == 0:
                        raise EvalError("除零")
                    value = float(value) / float(rhs)
            else:
                return value

    def parse_unary(self) -> Any:
        tok = self.peek()
        if tok and tok[0] == "op" and tok[1] in ("-", "+"):
            self.next()
            value = self.parse_unary()
            return -float(value) if tok[1] == "-" else float(value)
        return self.parse_primary()

    def parse_primary(self) -> Any:
        tok = self.next()
        kind, text = tok
        if kind == "op" and text == "(":
            value = self.parse_comparison()
            close = self.next()
            if not (close[0] == "op" and close[1] == ")"):
                raise EvalError("缺少右括号")
            return value
        if kind == "num":
            return float(text)
        if kind == "ref":
            coord = text.replace("$", "")
            return self.lookup(coord)
        if kind == "func":
            return self.parse_function(text)
        raise EvalError(f"意外 token: {tok}")

    def parse_function(self, name: str) -> Any:
        open_tok = self.next()
        if not (open_tok[0] == "op" and open_tok[1] == "("):
            raise EvalError(f"函数 {name} 后缺少 (")
        args: List[Any] = []
        if not (self.peek() and self.peek()[0] == "op" and self.peek()[1] == ")"):
            while True:
                args.append(self.parse_comparison())
                tok = self.next()
                if tok[0] == "op" and tok[1] == ",":
                    continue
                if tok[0] == "op" and tok[1] == ")":
                    break
                raise EvalError("函数参数分隔错误")
        else:
            self.next()
        upper = name.upper()
        if upper == "AND":
            return all(_truthy(a) for a in args)
        if upper == "OR":
            return any(_truthy(a) for a in args)
        if upper == "NOT":
            return not _truthy(args[0])
        raise EvalError(f"不支持的函数: {name}")


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    try:
        return float(value) != 0.0
    except (TypeError, ValueError):
        return bool(value)


def evaluate(formula: str, cell_values: Dict[str, Any]) -> Any:
    """求值已展开为具体坐标的公式；``cell_values`` 为 coord -> 数值/布尔/字符串。"""
    def lookup(coord: str) -> Any:
        if coord in cell_values and cell_values[coord] is not None:
            return cell_values[coord]
        return 0.0

    parser = _Parser(formula, lookup)
    return parser.parse()


def evaluate_bool(formula: str, cell_values: Dict[str, Any]) -> bool:
    return _truthy(evaluate(formula, cell_values))
