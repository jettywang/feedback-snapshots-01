"""Canonical backend print-report model and the per-material approvals.

One backend definition describes the print statistics table. It is rendered
two ways:

* the internal audit workbook keeps the existing configuration
  (:data:`INTERNAL_AUDIT_POLICY`) and therefore carries every row, every
  repeating title line and every header/footer fragment;
* the ordinary external workbook is rendered through
  :data:`EXTERNAL_APPROVAL_POLICY`, which grants separate approval for the body
  rows, the repeating title band (``repeat_rows`` / ``_xlnm.Print_Titles``)
  and the page header/footer fragments.

Only approved items are passed to XlsxWriter, so unapproved synthetic internal
values never enter the sheet XML, the shared strings table or any other part
of the delivered package.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import FrozenSet, Tuple

SHEET_NAME = "打印统计表"
REPORT_TITLE = "2026年11月渠道统计打印表"

# Distinctive synthetic internal-only values planted by the backend. These are
# the "合成内部值" that must be provably absent from the external package.
INTERNAL_MARKERS: Tuple[str, ...] = (
    "SYN-TITLE-MARKER-8F3A",
    "SYN-HEADER-3C91",
    "SYN-FOOTER-77B2",
    "SYN-BODY-03-7C21",
    "SYN-BODY-05-9D44",
    "合成内部值 8848",
    "内部成本合成值 999999",
    "audit-internal@example.invalid",
)

# Catch-all tokens that must not occur anywhere in the external package.
EXTERNAL_FORBIDDEN_TOKENS: Tuple[str, ...] = (
    "SYN",
    "合成",
    "INTERNAL",
    "audit-internal",
)

# Full-text fragments of rejected material, used by the package sweep in
# addition to the unique marker tokens.
REJECTED_TEXT_FRAGMENTS: Tuple[str, ...] = (
    "后台合成标题标记",
    "内审专用",
    "内部配置",
    "内部核验码",
    "合成渠道-校验03",
    "合成渠道-校验05",
    "内部试验区",
    "内部冻结",
)

COLUMNS: Tuple[str, ...] = (
    "序号",
    "渠道编码",
    "渠道名称",
    "区域",
    "申报金额(元)",
    "审核状态",
    "备注",
)
N_COLUMNS = len(COLUMNS)
LAST_COLUMN_LETTER = "G"  # COLUMNS has seven entries, A..G


@dataclass(frozen=True)
class TitleLine:
    """One line of the repeating print-title band."""

    item_id: str
    text: str
    approved_external: bool


@dataclass(frozen=True)
class ChromeFragment:
    """One independently approvable header/footer fragment."""

    item_id: str
    channel: str  # "header" or "footer"
    slot: str  # "left", "center" or "right"
    text: str
    approved_external: bool


@dataclass(frozen=True)
class BodyRow:
    """One statistics table row produced by the backend."""

    row_id: str
    code: str
    name: str
    region: str
    amount: int
    status: str
    note: str
    approved_external: bool
    markers: Tuple[str, ...] = ()

    def cells(self, sequence: int) -> Tuple[object, ...]:
        """Return the seven written cell values for an output sequence number."""
        return (
            sequence,
            self.code,
            self.name,
            self.region,
            self.amount,
            self.status,
            self.note,
        )


TITLE_LINES: Tuple[TitleLine, ...] = (
    TitleLine("T-MAIN", REPORT_TITLE, True),
    TitleLine(
        "T-INTERNAL",
        "后台合成标题标记 SYN-TITLE-MARKER-8F3A（内审专用，不随外发）",
        False,
    ),
)

CHROME_FRAGMENTS: Tuple[ChromeFragment, ...] = (
    ChromeFragment("H-LEFT", "header", "left", "2026年11月渠道统计打印表", True),
    ChromeFragment("H-CENTER", "header", "center", "渠道月度打印统计表", True),
    ChromeFragment("H-RIGHT", "header", "right", "内部配置 SYN-HEADER-3C91", False),
    ChromeFragment("F-LEFT", "footer", "left", "外发审批口径：仅批准材料可外发", True),
    ChromeFragment(
        "F-CENTER",
        "footer",
        "center",
        "外发审批版 · 数据范围已经批准",
        True,
    ),
    ChromeFragment(
        "F-RIGHT",
        "footer",
        "right",
        "内部核验码 SYN-FOOTER-77B2 · audit-internal@example.invalid",
        False,
    ),
)

BODY_ROWS: Tuple[BodyRow, ...] = (
    BodyRow(
        "R01", "CH-EAST-01", "华东直营渠道", "上海",
        128600, "已核准", "正常外发数据", True,
    ),
    BodyRow(
        "R02", "CH-SOUTH-02", "华南加盟渠道", "广州",
        96400, "已核准", "审批通过", True,
    ),
    BodyRow(
        "R03", "CH-SYN-INT-03", "合成渠道-校验03", "内部试验区",
        8848, "合成待核",
        "SYN-BODY-03-7C21 合成内部值 8848",
        False,
        markers=("SYN-BODY-03-7C21", "合成内部值 8848"),
    ),
    BodyRow(
        "R04", "CH-NORTH-04", "华北直营渠道", "北京",
        152300, "已核准", "正常外发数据", True,
    ),
    BodyRow(
        "R05", "CH-SYN-INT-05", "合成渠道-校验05", "内部试验区",
        999999, "内部冻结",
        "SYN-BODY-05-9D44 内部成本合成值 999999",
        False,
        markers=("SYN-BODY-05-9D44", "内部成本合成值 999999"),
    ),
)


@dataclass(frozen=True)
class ReleasePolicy:
    """Independent approval sets for body rows, titles and page chrome."""

    name: str
    body_row_ids: FrozenSet[str]
    title_line_ids: FrozenSet[str]
    header_fragment_ids: FrozenSet[str]
    footer_fragment_ids: FrozenSet[str]

    def approved_body_rows(self) -> Tuple[BodyRow, ...]:
        return tuple(row for row in BODY_ROWS if row.row_id in self.body_row_ids)

    def approved_title_lines(self) -> Tuple[TitleLine, ...]:
        return tuple(
            line for line in TITLE_LINES if line.item_id in self.title_line_ids
        )

    def approved_chrome(self, channel: str) -> Tuple[ChromeFragment, ...]:
        ids = (
            self.header_fragment_ids
            if channel == "header"
            else self.footer_fragment_ids
        )
        return tuple(
            fragment
            for fragment in CHROME_FRAGMENTS
            if fragment.channel == channel and fragment.item_id in ids
        )


# The internal audit edition keeps the backend's existing full configuration.
INTERNAL_AUDIT_POLICY = ReleasePolicy(
    name="internal-audit-existing-config",
    body_row_ids=frozenset(row.row_id for row in BODY_ROWS),
    title_line_ids=frozenset(line.item_id for line in TITLE_LINES),
    header_fragment_ids=frozenset(
        fragment.item_id for fragment in CHROME_FRAGMENTS
        if fragment.channel == "header"
    ),
    footer_fragment_ids=frozenset(
        fragment.item_id for fragment in CHROME_FRAGMENTS
        if fragment.channel == "footer"
    ),
)

# The ordinary external workbook carries only separately approved material.
EXTERNAL_APPROVAL_POLICY = ReleasePolicy(
    name="external-approved-only",
    body_row_ids=frozenset({"R01", "R02", "R04"}),
    title_line_ids=frozenset({"T-MAIN"}),
    header_fragment_ids=frozenset({"H-LEFT", "H-CENTER"}),
    footer_fragment_ids=frozenset({"F-LEFT", "F-CENTER"}),
)

# A narrowed scope adjustment used to prove that changing the external approval
# set changes only the external product; the internal audit config is untouched.
EXTERNAL_STRICT_POLICY = ReleasePolicy(
    name="external-strict-single-row",
    body_row_ids=frozenset({"R01"}),
    title_line_ids=frozenset({"T-MAIN"}),
    header_fragment_ids=frozenset({"H-LEFT"}),
    footer_fragment_ids=frozenset({"F-CENTER"}),
)

SLOT_CODES = {"left": "&L", "center": "&C", "right": "&R"}
SLOT_ORDER = ("left", "center", "right")


def compose_chrome(fragments: Tuple[ChromeFragment, ...]) -> str:
    """Compose a raw XlsxWriter header/footer string from approved fragments."""
    by_slot = {fragment.slot: fragment.text for fragment in fragments}
    parts = []
    for slot in SLOT_ORDER:
        if slot in by_slot:
            parts.append(SLOT_CODES[slot] + by_slot[slot])
    return "".join(parts)


def expected_chrome_text(policy: ReleasePolicy, channel: str) -> str:
    return compose_chrome(policy.approved_chrome(channel))


def expected_layout(policy: ReleasePolicy) -> dict:
    """Independent layout expectation used by the package verifier.

    The renderer places approved title lines first (contiguous band), then the
    column header row, then approved body rows in canonical order.
    """
    title_count = len(policy.approved_title_lines())
    body_count = len(policy.approved_body_rows())
    column_header_excel_row = title_count + 1
    first_body_excel_row = column_header_excel_row + 1
    last_excel_row = first_body_excel_row + body_count - 1

    if title_count == 0:
        titles_ref = None
    elif title_count == 1:
        titles_ref = f"{SHEET_NAME}!$1:$1"
    else:
        titles_ref = f"{SHEET_NAME}!$1:${title_count}"

    return {
        "title_count": title_count,
        "title_excel_rows": list(range(1, title_count + 1)),
        "column_header_excel_row": column_header_excel_row,
        "first_body_excel_row": first_body_excel_row,
        "body_excel_rows": list(range(first_body_excel_row, last_excel_row + 1)),
        "last_excel_row": last_excel_row,
        "print_titles_ref": titles_ref,
        "print_area_ref": (
            f"{SHEET_NAME}!$A$1:${LAST_COLUMN_LETTER}${last_excel_row}"
        ),
        "header_text": expected_chrome_text(policy, "header"),
        "footer_text": expected_chrome_text(policy, "footer"),
    }
