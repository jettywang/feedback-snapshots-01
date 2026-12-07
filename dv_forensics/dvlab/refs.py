"""A1 引用解析与“逐格相对引用”模型。

模型语义（与 OOXML/电子表格填充约定一致，且不依赖办公软件）：

* 一条 <dataValidation> 的公式按其 sqref 区域的左上角作为“公式帧原点”
  （formula frame origin）。存储的公式字面量就是在该原点格上书写的形式。
* 对 sqref 内的每个目标格 T，相对引用按位移 ``T - origin`` 做填充式平移；
  带 ``$`` 的行/列分量保持锚定。
* 若公式里的首个相对格引用与 sqref 左上角不一致（复制公式后只改了范围、
  没有重锚公式），则在原点格上公式仍按字面坐标求值 —— 这正是“公式看起来
  一样、实际引用另一列基准”的结构性来源。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# 1-based 坐标
Coord = Tuple[int, int]  # (row, col)


def col_to_num(col: str) -> int:
    """把 ``A`` / ``AA`` 列名转成 1-based 列号。"""
    n = 0
    for ch in col:
        n = n * 26 + (ord(ch.upper()) - 64)
    return n


def num_to_col(n: int) -> str:
    """把 1-based 列号转成列名。"""
    out: List[str] = []
    while n:
        n, r = divmod(n - 1, 26)
        out.append(chr(65 + r))
    return "".join(reversed(out))


def a1(row: int, col: int, row_abs: bool = False, col_abs: bool = False) -> str:
    return ("$" if col_abs else "") + num_to_col(col) + ("$" if row_abs else "") + str(row)


def parse_a1(text: str) -> Dict[str, object]:
    """解析单个 A1 格引用，如 ``$D6`` / ``B$6`` / ``H2``。"""
    m = re.fullmatch(r"\$?([A-Z]{1,3})\$?([1-9][0-9]*)", text.strip())
    if not m:
        raise ValueError(f"不是合法的 A1 格引用: {text!r}")
    col_part, row_part = m.group(1), m.group(2)
    return {
        "col": col_to_num(col_part),
        "row": int(row_part),
        "col_abs": text.strip().startswith("$") or ("$" + col_part) in text,
        "row_abs": ("$" + row_part) in text,
        "raw": text.strip(),
    }


@dataclass(frozen=True)
class Ref:
    row: int
    col: int
    row_abs: bool = False
    col_abs: bool = False
    raw: str = ""
    sheet: Optional[str] = None

    def shifted(self, drow: int, dcol: int) -> "Ref":
        return Ref(
            row=self.row if self.row_abs else self.row + drow,
            col=self.col if self.col_abs else self.col + dcol,
            row_abs=self.row_abs,
            col_abs=self.col_abs,
            raw=self.raw,
            sheet=self.sheet,
        )

    def coord(self) -> str:
        return a1(self.row, self.col)


# 公式中的引用 token：可选 sheet 前缀 + 格引用，可选 : 区间端点。
_REF_RE = re.compile(
    r"(?P<sheet>(?:'(?:[^']|'')+'|[A-Za-z_][A-Za-z0-9_.]*)!)?"
    r"(?P<c1>\$?[A-Z]{1,3})(?P<r1>\$?[1-9][0-9]*)"
    r"(?:\s*:\s*(?P<c2>\$?[A-Z]{1,3})(?P<r2>\$?[1-9][0-9]*))?"
)
_STRING_RE = re.compile(r'"(?:[^"]|"")*"')


@dataclass
class RefHit:
    start: int
    end: int
    raw: str
    first: Ref
    second: Optional[Ref] = None  # 区间右端点（公式内区间）

    @property
    def is_range(self) -> bool:
        return self.second is not None


def mask_strings(formula: str) -> str:
    """把公式里的字符串字面量替换成等长空格，避免误匹配其中的字母数字。"""
    def _mask(m: re.Match) -> str:
        return " " * len(m.group(0))

    return _STRING_RE.sub(_mask, formula)


def iter_refs(formula: str) -> List[RefHit]:
    """列出公式中所有单元格/区间引用（保留在原公式中的位置）。"""
    masked = mask_strings(formula)
    hits: List[RefHit] = []
    for m in _REF_RE.finditer(masked):
        sheet = m.group("sheet")
        if sheet:
            sheet = sheet[:-1].strip("'")
        c1_raw = m.group("c1")
        r1_raw = m.group("r1")
        first = Ref(
            row=int(re.sub(r"\D", "", r1_raw)),
            col=col_to_num(re.sub(r"\$", "", c1_raw)),
            row_abs="$" in r1_raw,
            col_abs=c1_raw.startswith("$"),
            raw=m.group(0),
            sheet=sheet,
        )
        second = None
        if m.group("c2") and m.group("r2"):
            c2_raw, r2_raw = m.group("c2"), m.group("r2")
            second = Ref(
                row=int(re.sub(r"\D", "", r2_raw)),
                col=col_to_num(re.sub(r"\$", "", c2_raw)),
                row_abs="$" in r2_raw,
                col_abs=c2_raw.startswith("$"),
                raw=m.group(0),
                sheet=sheet,
            )
        hits.append(RefHit(m.start(), m.end(), m.group(0), first, second))
    return hits


def parse_sqref(sqref: str) -> List[str]:
    """把 sqref 属性拆成区域 token 列表（空格分隔；兼容单个格）。"""
    return [tok for tok in (sqref or "").split() if tok]


def area_cells(area: str) -> List[Coord]:
    """展开一个 sqref 区域 token 为有序的 1-based 坐标列表（行优先）。"""
    if ":" in area:
        left, right = area.split(":", 1)
        p1, p2 = parse_a1(left), parse_a1(right)
        r1, r2 = sorted((int(p1["row"]), int(p2["row"])))
        c1, c2 = sorted((int(p1["col"]), int(p2["col"])))
    else:
        p = parse_a1(area)
        r1 = r2 = int(p["row"])
        c1 = c2 = int(p["col"])
    return [(r, c) for r in range(r1, r2 + 1) for c in range(c1, c2 + 1)]


def area_origin(area: str) -> Coord:
    """区域帧原点 = 左上角（最小行、最小列）。"""
    cells = area_cells(area)
    return min(r for r, _ in cells), min(c for _, c in cells)


@dataclass
class ResolvedRef:
    source_token: str
    source_coord: str
    target: Coord
    origin: Coord
    drow: int
    dcol: int
    resolved: str
    row_abs: bool
    col_abs: bool
    is_range: bool = False
    resolved_second: Optional[str] = None


@dataclass
class Instance:
    """一条规则在某个目标格上展开后的公式实例。"""
    sheet: str
    rule_id: str
    target: str
    origin: str
    area: str
    formula_role: str  # formula1 / formula2
    source_formula: str
    instance_formula: str
    refs: List[ResolvedRef] = field(default_factory=list)
    frame_mismatch: bool = False


def expand_instance(
    sheet: str,
    rule_id: str,
    formula: str,
    target: Coord,
    origin: Coord,
    area: str,
    formula_role: str = "formula1",
) -> Instance:
    """把存储公式按目标格相对帧原点的位移展开为具体坐标实例。"""
    drow = target[0] - origin[0]
    dcol = target[1] - origin[1]
    hits = iter_refs(formula)

    resolutions: List[ResolvedRef] = []
    replacements: Dict[int, str] = {}

    for hit in hits:
        f1 = hit.first.shifted(drow, dcol)
        resolved1 = f1.coord()
        resolved2 = None
        if hit.second is not None:
            f2 = hit.second.shifted(drow, dcol)
            resolved2 = f2.coord()
            replacement = f"{resolved1}:{resolved2}"
        else:
            replacement = resolved1

        resolutions.append(
            ResolvedRef(
                source_token=hit.raw,
                source_coord=hit.first.coord(),
                target=target,
                origin=origin,
                drow=drow,
                dcol=dcol,
                resolved=resolved1 if hit.second is None else f"{resolved1}:{resolved2}",
                row_abs=hit.first.row_abs,
                col_abs=hit.first.col_abs,
                is_range=hit.second is not None,
                resolved_second=resolved2,
            )
        )
        replacements[hit.start] = replacement  # type: ignore[assignment]

    # 从后往前替换，保持偏移有效。
    instance_text = formula
    for hit in sorted(hits, key=lambda h: h.start, reverse=True):
        instance_text = instance_text[: hit.start] + replacements[hit.start] + instance_text[hit.end :]

    target_a1 = a1(*target)
    origin_a1 = a1(*origin)

    # 帧失配启发式：公式中第一个裸格引用的字面坐标 != sqref 原点。
    frame_mismatch = False
    if hits:
        first_coord = hits[0].first.coord()
        frame_mismatch = first_coord != origin_a1

    return Instance(
        sheet=sheet,
        rule_id=rule_id,
        target=target_a1,
        origin=origin_a1,
        area=area,
        formula_role=formula_role,
        source_formula=formula,
        instance_formula=instance_text,
        refs=resolutions,
        frame_mismatch=frame_mismatch,
    )


def expand_rule_instances(sheet: str, rule: Dict[str, object]) -> List[Instance]:
    """对一条解包出的规则，展开其所有 sqref 目标格 × 两个公式槽位的实例。"""
    instances: List[Instance] = []
    rule_id = str(rule.get("rule_id") or rule.get("index") or "R")
    for area in parse_sqref(str(rule.get("sqref", ""))):
        origin = area_origin(area)
        for target in area_cells(area):
            for role in ("formula1", "formula2"):
                formula = rule.get(role)
                if formula is None or formula == "":
                    continue
                instances.append(
                    expand_instance(sheet, rule_id, str(formula), target, origin, area, role)
                )
    return instances
