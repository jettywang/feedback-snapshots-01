"""Conservative recomputation of the customer-number display from a real
workbook number-format definition.

The gate is deliberately narrow: a display value is emitted only when the
format string was actually found in that workbook's format table AND the
tokens used for the identifier (zero/# placeholders, quoted constants, escaped
literals and ordinary literal characters) are fully explained by the small
renderer below.  Anything involving date/time tokens, bracket directives
(colours/conditions/locales), decimals, percent or thousands scaling is
reported as an unexplainable evidence gap instead of guessing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

DATE_LETTERS = set("ymdhsYMDHS")


@dataclass
class RenderResult:
    ok: bool
    display: Optional[str] = None
    zero_width: Optional[int] = None
    literals: List[str] = field(default_factory=list)
    explained_tokens: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "display": self.display,
            "zero_pad_width": self.zero_width,
            "literals": self.literals,
            "explained_tokens": self.explained_tokens,
            "reasons": self.reasons,
        }


def split_sections(format_str: str) -> List[str]:
    sections: List[str] = []
    buf: List[str] = []
    i = 0
    in_quote = False
    while i < len(format_str):
        ch = format_str[i]
        if ch == '"':
            in_quote = not in_quote
            buf.append(ch)
        elif ch == ";" and not in_quote:
            sections.append("".join(buf))
            buf = []
        elif ch == "\\" and i + 1 < len(format_str):
            buf.append(ch)
            buf.append(format_str[i + 1])
            i += 1
        else:
            buf.append(ch)
        i += 1
    sections.append("".join(buf))
    return sections


def tokenize_section(section: str) -> List[Tuple[str, str]]:
    tokens: List[Tuple[str, str]] = []
    i = 0
    while i < len(section):
        ch = section[i]
        if ch == '"':
            parts: List[str] = []
            i += 1
            while i < len(section):
                if section[i] == '"':
                    if i + 1 < len(section) and section[i + 1] == '"':
                        parts.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                parts.append(section[i])
                i += 1
            tokens.append(("lit", "".join(parts)))
        elif ch == "\\" and i + 1 < len(section):
            tokens.append(("lit", section[i + 1]))
            i += 2
        elif ch == "[":
            end = section.find("]", i)
            if end == -1:
                tokens.append(("unknown", ch))
                i += 1
            else:
                tokens.append(("bracket", section[i + 1:end]))
                i = end + 1
        elif ch in ("0", "#"):
            tokens.append(("digit0" if ch == "0" else "digitt", ch))
            i += 1
        elif ch == ".":
            tokens.append(("decimal", ch))
            i += 1
        elif ch == ",":
            tokens.append(("thousands", ch))
            i += 1
        elif ch == "%":
            tokens.append(("percent", ch))
            i += 1
        elif ch in DATE_LETTERS:
            tokens.append(("datetime", ch))
            i += 1
        else:
            tokens.append(("lit", ch))
            i += 1
    return tokens


def choose_section(format_str: str, value: float) -> str:
    sections = split_sections(format_str)
    if len(sections) == 1:
        return sections[0]
    if value < 0 and len(sections) >= 2:
        return sections[1]
    if value == 0 and len(sections) >= 3:
        return sections[2]
    return sections[0]


def recompute_display(format_str: str, value: Any) -> RenderResult:
    if not isinstance(format_str, str) or not format_str:
        return RenderResult(False, reasons=["format definition missing or empty"])
    try:
        numeric_value = float(value)
    except (TypeError, ValueError):
        return RenderResult(False, reasons=["cell value is not numeric: %r" % (value,)])
    section = choose_section(format_str, numeric_value)
    tokens = tokenize_section(section)

    reasons: List[str] = []
    explained: List[str] = []
    literals: List[str] = []
    mandatory_slots = 0
    for kind, text in tokens:
        if kind == "digit0":
            mandatory_slots += 1
            explained.append("0")
        elif kind == "digitt":
            explained.append("#")
        elif kind == "lit":
            literals.append(text)
            explained.append("literal:%r" % text)
        elif kind == "bracket":
            reasons.append("bracket directive [%s] is not interpreted" % text)
        elif kind == "datetime":
            reasons.append("date/time token %r cannot explain an identifier" % text)
        elif kind == "decimal":
            reasons.append("decimal placeholder '.' not supported for ID recompute")
        elif kind == "thousands":
            reasons.append("thousands separator ',' not supported for ID recompute")
        elif kind == "percent":
            reasons.append("percent scaling '%%' changes the value semantics")
        else:
            reasons.append("unknown format token %r" % text)

    if reasons:
        return RenderResult(False, literals=literals, explained_tokens=explained,
                            reasons=reasons)
    if mandatory_slots == 0:
        return RenderResult(False, literals=literals, explained_tokens=explained,
                           reasons=["format has no mandatory '0' digit placeholder"])
    if not float(numeric_value).is_integer():
        return RenderResult(False, literals=literals, explained_tokens=explained,
                            reasons=["identifier value is not integral: %r" % value])

    digits = str(abs(int(numeric_value)))
    if len(digits) < mandatory_slots:
        digits = digits.zfill(mandatory_slots)

    pieces: List[str] = []
    digit_pos = len(digits)
    for kind, text in reversed(tokens):
        if kind == "digit0":
            digit_pos -= 1
            pieces.append(digits[digit_pos])
        elif kind == "digitt":
            if digit_pos > 0:
                digit_pos -= 1
                pieces.append(digits[digit_pos])
            else:
                pieces.append("")
        else:
            pieces.append(text)
    display = "".join(reversed(pieces))
    return RenderResult(True, display=display, zero_width=mandatory_slots,
                        literals=literals, explained_tokens=explained)


SELFTEST_CASES = [
    ("00000", 123.0, "00123"),
    ("00000", 42.0, "00042"),
    ('"CUST-"00000', 123.0, "CUST-00123"),
    ("000000", 123.0, "000123"),
    ('"B-"000000', 789.0, "B-000789"),
    ("00-0000", 123.0, "00-0123"),
    ("00000;[Red]-00000", 123.0, "00123"),
]

SELFTEST_REFUSALS = [
    ("yyyy-mm-dd", 2741.0),
    ("[Red]00000", 123.0),
    ("0.0%", 0.974),
    ('"PREFIX"yyyy', 40000.0),
]


def run_selftest() -> Dict[str, Any]:
    passed: List[Dict[str, Any]] = []
    failures: List[Dict[str, Any]] = []
    for fmt, value, expected in SELFTEST_CASES:
        result = recompute_display(fmt, value)
        ok = result.ok and result.display == expected
        item = {"format": fmt, "value": value, "expected": expected,
                "actual": result.display, "ok": ok}
        (passed if ok else failures).append(item)
    refusals = []
    for fmt, value in SELFTEST_REFUSALS:
        result = recompute_display(fmt, value)
        ok = not result.ok
        refusals.append({"format": fmt, "value": value, "ok": ok,
                         "reasons": result.reasons})
        if not ok:
            failures.append({"format": fmt, "value": value,
                             "expected": "gate refusal", "actual": result.to_dict(),
                             "ok": False})
    return {"passed_count": len(passed), "failure_count": len(failures),
            "passed": passed, "refusals": refusals, "failures": failures}


if __name__ == "__main__":
    import json

    report = run_selftest()
    print(json.dumps(report, ensure_ascii=False, indent=2))
    raise SystemExit(1 if report["failure_count"] else 0)
