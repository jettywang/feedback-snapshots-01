# ruff: noqa: RUF001  # The report is intentionally written in Chinese with full-width punctuation.
"""Revocable patch-approval checklist with adjacent boundaries.

Run from the repository root with the project environment::

    .venv/bin/python examples/revocable_patch_approvals.py

The scenario (补丁治理 / patch governance):

* ``APR-STD-14`` is the standing patch approval for the ``1.4`` line, written
  with two-segment boundary notation and a **closed** upper endpoint at the
  adjacent version ``1.5`` (``>=1.4,<=1.5``).
* ``APR-EMG-15`` is a temporary emergency exemption that also uses the
  two-segment convention (``>=1.5,<1.7``); it shares the boundary point
  ``1.5`` with the standing approval and explicitly admits prereleases inside
  its range.  It is withdrawn early in this run.

The same independent sample list is evaluated before and after the revocation.
The script prints the merged display range, its source provenance, both
check tables, the substantive changes, the versions still retained, and a
contrast with the incorrect "subtract the withdrawn range from the merged
value" shortcut.  It exits non-zero if any invariant fails.
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from packaging.version import Version  # noqa: E402

from dep_logic.approvals import (  # noqa: E402
    Approval,
    ApprovalRegistry,
    PrereleasePolicy,
    Verdict,
    naive_subtract_from_display,
)

STD_ID = "APR-STD-14"
EMG_ID = "APR-EMG-15"
WITHDRAWN_AT = "2026-12-05T09:00:00+08:00"
WITHDRAW_REASON = (
    "紧急豁免提前撤回：相邻闭端点 1.5 仍由常驻批准 APR-STD-14 覆盖，"
    "1.5.1–1.6 段改走常规补丁流程确认"
)

APPROVALS = [
    Approval(
        id=STD_ID,
        expression=">=1.4,<=1.5",
        title="常驻补丁批准（1.4 系列）",
        owner="补丁治理值班组",
        prerelease_policy=PrereleasePolicy.STABLE_ONLY,
        granted_at="2026-11-20T10:00:00+08:00",
        note="边界按原表达语义：上界 1.5 为闭端点，两段写法 1.5 等价于 1.5.0",
    ),
    Approval(
        id=EMG_ID,
        expression=">=1.5,<1.7",
        title="临时两段版本紧急豁免（1.5–1.6 修复线）",
        owner="安全应急响应",
        prerelease_policy=PrereleasePolicy.INCLUDE_IN_RANGE,
        granted_at="2026-12-01T18:30:00+08:00",
        note="工具临时允许两段版本登记；显式放行范围内候选版，边界仍按 PEP 440 排序",
    ),
]

# Independent samples: boundary roles include the shared closed boundary in
# both two-segment and canonical three-segment spelling, an exclusive upper
# boundary, and a prerelease inside the exemption-only segment.
SAMPLES: list[tuple[str, str]] = [
    ("1.3.9", "合并范围之下（远离边界）"),
    ("1.4.0", "STD-14 下界闭端点"),
    ("1.4.9", "STD-14 区间内部"),
    ("1.5", "相邻共享边界 · 两段写法"),
    ("1.5.0", "相邻共享边界 · 三段规范写法"),
    ("1.5.1", "EMG 独占段 · 贴共享边界内侧"),
    ("1.6", "EMG 段内 · 两段写法"),
    ("1.6.0rc1", "EMG 段内预发布 · 显式政策放行"),
    ("1.5.0rc1", "共享边界附近预发布 · 低于 1.5"),
    ("1.7", "EMG 上界开端点（<1.7 为开）"),
    ("1.7.0", "合并上界之外"),
]

EXPECTED_BEFORE = {
    "1.3.9": False,
    "1.4.0": True,
    "1.4.9": True,
    "1.5": True,
    "1.5.0": True,
    "1.5.1": True,
    "1.6": True,
    "1.6.0rc1": True,
    "1.5.0rc1": False,
    "1.7": False,
    "1.7.0": False,
}
EXPECTED_AFTER = {
    "1.3.9": False,
    "1.4.0": True,
    "1.4.9": True,
    "1.5": True,
    "1.5.0": True,
    "1.5.1": False,
    "1.6": False,
    "1.6.0rc1": False,
    "1.5.0rc1": False,
    "1.7": False,
    "1.7.0": False,
}


def approval_cell(verdict, approval_id: str, withdrawn: set[str]) -> str:
    if approval_id in withdrawn:
        return "已撤回"
    hit = verdict.hit_for(approval_id)
    if hit is None:
        return "无记录"
    if hit.approved:
        return "批准"
    if hit.prerelease_rejected_by_policy:
        return "拒绝(预发布政策)"
    return "不满足边界"


def render_table(
    entries: list[tuple[str, str, Verdict]], *, withdrawn: set[str]
) -> list[str]:
    lines = [
        "| 样例版本 | 边界角色 | APR-STD-14 | APR-EMG-15 | 有效来源 | 结论 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for version, role, verdict in entries:
        std_cell = approval_cell(verdict, STD_ID, withdrawn)
        emg_cell = approval_cell(verdict, EMG_ID, withdrawn)
        sources = ", ".join(verdict.sources) or "—"
        decision = "批准" if verdict.approved else "不批准"
        lines.append(
            f"| `{version}` | {role} | {std_cell} | {emg_cell} "
            f"| {sources} | {decision} |"
        )
    return lines


def main() -> int:
    registry = ApprovalRegistry(APPROVALS)

    print("=" * 78)
    print("可撤回的版本审批表达 · 补丁治理相邻边界小清单（基于 dep-logic）")
    print("=" * 78)
    print("政策：每条审批保留原始 PEP 440 表达式与开闭边界语义；预发布按审批记录")
    print("      的显式政策判定（默认 stable_only；include_in_range 时按原表达式")
    print("      边界与 PEP 440 排序），不依赖 packaging 26 的 prereleases=None 默认。")
    print("撤回模型：登记原批准 -> dep-logic 逻辑或合并仅用于显示并留存来源台账")
    print("          -> revoke(APR-EMG-15) -> 用剩余批准的原范围重新逐样例判定。")

    print("\n[1] 审批台账（原范围与边界语义为准）")
    print("| 审批 ID | 性质 | 原始表达 | 预发布政策 | 说明 |")
    print("| --- | --- | --- | --- | --- |")
    kind = {STD_ID: "常驻批准", EMG_ID: "临时紧急豁免（撤回对象）"}
    for approval in APPROVALS:
        print(
            f"| `{approval.id}` | {kind[approval.id]} | `{approval.expression}` "
            f"| `{approval.prerelease_policy.value}` | {approval.note} |"
        )

    provenance = registry.provenance()
    display_before = registry.display_expression()
    naive = naive_subtract_from_display(
        registry.merged_display(), registry.specifier(EMG_ID)
    )
    naive_boundary_15 = naive.contains(Version("1.5"), prereleases=False)

    print("\n[2] 合并显示范围与来源还原（合并串可回溯实际来源）")
    print(f"合并显示范围: `{display_before}`（dep-logic 对两条原范围做 OR 化简）")
    for segment in provenance.segments:
        source_text = ", ".join(
            f"`{sid}`=`{registry.get(sid).expression}`" for sid in segment.sources
        )
        print(f"显示段 `{segment.expression}`  <-  实际来源: {source_text}")
    print("相邻共享边界台账（同一版本点上的多份审批与各自端点语义）:")
    for boundary_version, facts in provenance.shared_boundaries:
        detail = " ; ".join(
            f"`{fact.approval_id}` {fact.render()}"
            f"（{'闭' if fact.inclusive else '开'}端点）"
            for fact in facts
        )
        print(f"  - `{boundary_version}`: {detail}")
    print("  => `1.5` 是 STD-14 的闭上界与 EMG-15 的闭下界，两份审批在该点重叠；")
    print("     合并串 `>=1.4,<1.7` 已看不到 `1.5` 的端点归属，来源台账可完整还原。")

    check = registry.revocation_diff(
        SAMPLES,
        EMG_ID,
        WITHDRAW_REASON,
        revoked_at=WITHDRAWN_AT,
    )

    print("\n[3] 撤回之前 · 独立版本样例核对（同一组样例）")
    before_entries = [(row.version, row.role, row.before) for row in check.rows]
    for line in render_table(before_entries, withdrawn=set()):
        print(line)

    revocation = check.revocation
    print("\n[4] 执行提前撤回")
    print(
        f"revoke(`{revocation.approval_id}`) at {revocation.revoked_at}\n"
        f"原因: {revocation.reason}"
    )
    print(
        f"撤回后合并显示范围: `{registry.display_expression()}`"
        f"（仅剩 APR-STD-14 原表达，闭端点 `<=1.5` 原样保留）"
    )

    print("\n[5] 撤回之后 · 同一组独立版本样例核对")
    after_entries = [(row.version, row.role, row.after) for row in check.rows]
    for line in render_table(after_entries, withdrawn={EMG_ID}):
        print(line)

    lost = check.changed_rows
    retained = check.retained_rows
    unchanged_denied = check.unchanged_denied_rows

    print("\n[6] 实质变化（撤回导致批准结论翻转：批准 -> 不批准）")
    if lost:
        for row in lost:
            before_sources = ", ".join(row.before.sources)
            print(
                f"  - `{row.version}`（{row.role}）: 撤回前由 {before_sources} 批准；"
                f"撤回后无任何活跃批准来源 -> 失批，需按常规流程确认"
            )
    else:
        print("  - 无")

    print("\n[7] 仍保留版本（撤回后依旧批准，注明实际来源）")
    for row in retained:
        sources = ", ".join(row.after.sources)
        extra = ""
        boundary_row = next((r for r in check.rows if r.version == row.version), None)
        if boundary_row is not None and row.version in {"1.5", "1.5.0"}:
            extra = (
                f"（撤回前来源 {', '.join(boundary_row.before.sources)}；"
                "相邻闭端点由 STD-14 独立保住）"
            )
        print(f"  - `{row.version}`（{row.role}）<- {sources} {extra}")

    print("\n[8] 边界语义不变、始终未批准的样例")
    for row in unchanged_denied:
        print(f"  - `{row.version}`（{row.role}）: 撤回前后均不批准")

    print("\n[9] 反例对照：为什么不能从合并显示值直接减去被撤豁免")
    print(
        f"错误捷径: `{display_before}` & ~`{APPROVALS[1].expression}` "
        f"=> `{naive}`；`{naive}` 对 `1.5` 的判定 = {naive_boundary_15} "
        "（把 STD-14 仍批准的共享闭端点误删）"
    )
    after_boundary = registry.evaluate("1.5")
    print(
        "本工具做法: 撤回后用剩余原范围重算 -> "
        f"{STD_ID} 原表达 `{registry.get(STD_ID).expression}`；"
        f"对 `1.5` 的判定 = {after_boundary.approved}，"
        f"来源 = {', '.join(after_boundary.sources)}"
    )

    # ---- Hard self-checks: the acceptance contract must hold ----
    errors: list[str] = []
    for row in check.rows:
        if row.before.approved != EXPECTED_BEFORE[row.version]:
            errors.append(f"before mismatch at {row.version}")
        if row.after.approved != EXPECTED_AFTER[row.version]:
            errors.append(f"after mismatch at {row.version}")
    boundary_15 = next(row for row in check.rows if row.version == "1.5")
    if boundary_15.before.sources != (STD_ID, EMG_ID):
        errors.append("1.5 before should be sourced by both approvals")
    if boundary_15.after.sources != (STD_ID,):
        errors.append("1.5 after must be retained by APR-STD-14 only")
    if {row.version for row in lost} != {"1.5.1", "1.6", "1.6.0rc1"}:
        errors.append("unexpected set of substantively changed samples")
    if {row.version for row in retained} != {"1.4.0", "1.4.9", "1.5", "1.5.0"}:
        errors.append("unexpected set of retained samples")
    shared_versions = {version for version, _facts in provenance.shared_boundaries}
    if Version("1.5") not in shared_versions:
        errors.append("shared boundary 1.5 missing from provenance ledger")
    if naive_boundary_15 is not False:
        errors.append("naive subtraction contrast should reject 1.5")
    if after_boundary.approved is not True:
        errors.append("registry re-evaluation must keep 1.5 approved")
    if registry.is_revoked(EMG_ID) is not True:
        errors.append("EMG-15 should be marked revoked")

    print("\n" + "=" * 78)
    if errors:
        print("SELF-CHECK FAILED:")
        for error in errors:
            print(f"  - {error}")
        return 1
    print(
        "SELF-CHECK OK: 撤回前后 11 个独立样例全部符合预期；相邻边界 1.5 双来源"
        " -> 撤一后由 STD-14 保留；实质变化 3 项，仍保留 4 项；预发布政策生效。"
    )
    print("=" * 78)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
