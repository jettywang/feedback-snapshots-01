"""Project authorization policy evaluation (the *authorization* evidence).

This module walks the expression AST produced by license-expression and applies
the project gate's own policy plus its approval ledger. The key rule from the
scenario is enforced here:

    a regular license grant in ``regular_licenses`` covers a bare license
    symbol only. A ``LICENSE WITH EXCEPTION`` node is a different combination
    and needs a matching, active, project-scoped exception approval -- adding
    the license key to the vocabulary does not create that grant.

Boolean AND/OR structure is honored: AND needs every branch authorized, OR
accepts any fully authorized branch (dual-licensed choice).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from license_expression import LicenseSymbol, LicenseWithExceptionSymbol

from release_gate.model import (
    DutyAction,
    Approval,
    ProjectGate,
    UnitDecision,
    Verdict,
)


@dataclass
class NodeEvaluation:
    authorized: bool
    units: list[UnitDecision]
    blocking_units: list[UnitDecision]


def _evaluate_unit(
    node,
    project: ProjectGate,
    approvals: list[Approval],
    vocab_fingerprint: str,
) -> UnitDecision:
    if isinstance(node, LicenseWithExceptionSymbol):
        license_key = node.license_symbol.key
        exception_key = node.exception_symbol.key
        canonical = node.render("{symbol.key}")
        combo = f"{license_key} WITH {exception_key}"

        if project.exception_combo_policy == "hard_deny":
            return UnitDecision(
                unit_kind="with_combo",
                canonical=canonical,
                license_key=license_key,
                exception_key=exception_key,
                recognized=True,
                authorized=False,
                reason=(
                    f"项目 {project.project_id} 的例外组合策略为 hard_deny："
                    f"策略明示禁止 {combo}，任何词表登记或批准都不能放行"
                ),
            )

        matching = [
            approval
            for approval in approvals
            if approval.matches_combo(project.project_id, license_key, exception_key)
        ]
        if matching:
            approval = matching[0]
            fingerprint_match = approval.vocab_fingerprint_at_grant in (
                None,
                vocab_fingerprint,
            )
            return UnitDecision(
                unit_kind="with_combo",
                canonical=canonical,
                license_key=license_key,
                exception_key=exception_key,
                recognized=True,
                authorized=True,
                grant_source=f"approval:{approval.approval_id}",
                reason=f"命中项目 {project.project_id} 的有效例外批准 {approval.approval_id}",
                approval_fingerprint_match=fingerprint_match,
            )

        return UnitDecision(
            unit_kind="with_combo",
            canonical=canonical,
            license_key=license_key,
            exception_key=exception_key,
            recognized=True,
            authorized=False,
            reason=(
                f"常规许可授权只覆盖不带 WITH 例外的裸表达式；{combo} 是独立组合，"
                f"项目 {project.project_id} 台账中没有匹配的有效例外批准"
            ),
        )

    if isinstance(node, LicenseSymbol):
        key = node.key
        canonical = node.render("{symbol.key}")
        if key in project.regular_licenses:
            return UnitDecision(
                unit_kind="plain",
                canonical=canonical,
                license_key=key,
                exception_key=None,
                recognized=True,
                authorized=True,
                grant_source=f"policy:{project.policy_version}",
                reason=f"裸许可 {key} 在项目常规许可清单内（{project.regular_scope_note}）",
            )
        return UnitDecision(
            unit_kind="plain",
            canonical=canonical,
            license_key=key,
            exception_key=None,
            recognized=True,
            authorized=False,
            reason=f"裸许可 {key} 不在项目 {project.project_id} 的常规授权清单中",
        )

    raise TypeError(f"Unsupported AST node: {type(node).__name__}")


def evaluate_node(
    node,
    project: ProjectGate,
    approvals: list[Approval],
    vocab_fingerprint: str,
) -> NodeEvaluation:
    """Recursively evaluate a parsed license-expression AST node."""
    if isinstance(node, (LicenseWithExceptionSymbol, LicenseSymbol)):
        unit = _evaluate_unit(node, project, approvals, vocab_fingerprint)
        return NodeEvaluation(
            authorized=unit.authorized,
            units=[unit],
            blocking_units=[] if unit.authorized else [unit],
        )

    args = tuple(getattr(node, "args", ()))
    if not args:
        # Defensive: an unknown leaf shape must not be silently authorized.
        return NodeEvaluation(authorized=False, units=[], blocking_units=[])

    child_evaluations = [
        evaluate_node(child, project, approvals, vocab_fingerprint) for child in args
    ]
    units = [unit for child in child_evaluations for unit in child.units]
    blocking = [unit for child in child_evaluations for unit in child.blocking_units]

    type_name = type(node).__name__.upper()
    if "OR" in type_name:
        # Dual-licensed / alternative branches: one fully authorized branch wins.
        authorized = any(child.authorized for child in child_evaluations)
        if authorized:
            blocking = []
    else:
        # AND and any other conjunctive node: every branch must be authorized.
        authorized = all(child.authorized for child in child_evaluations)

    return NodeEvaluation(authorized=authorized, units=units, blocking_units=blocking)


def classify_denial(project: ProjectGate, evaluation: NodeEvaluation) -> tuple[str, str]:
    """Map a failed authorization evaluation to (verdict, duty action)."""
    blocking = evaluation.blocking_units
    combo_blocks = [unit for unit in blocking if unit.unit_kind == "with_combo"]
    if combo_blocks:
        unit = combo_blocks[0]
        if project.exception_combo_policy == "hard_deny":
            return Verdict.COMBO_NOT_APPROVED.value, DutyAction.STOP_RELEASE.value
        return Verdict.COMBO_NOT_APPROVED.value, project.duty_on_combo_denied or (
            DutyAction.RECONFIRM_EXCEPTION.value
        )
    if blocking:
        return Verdict.PLAIN_NOT_AUTHORIZED.value, DutyAction.RECONFIRM_EXCEPTION.value
    return Verdict.AUTHORIZED.value, DutyAction.PROCEED.value
