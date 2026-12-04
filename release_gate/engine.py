"""Orchestration for the release-gate duty scenario.

Every gate evaluation goes through the real license-expression parser; this
module only wires the separated vocabulary / policy / approval stores together
and sequences the operational narrative required by FB-20261205-WORK-58481:

    round 1 (both project gates, exception approval not opened)
    -> register the ordinary local identifier in the company vocabulary
    -> recheck the previous conclusions and the old approval at current version
    -> open exactly one exception approval (internal project)
    -> round 2 (both project gates again)
    -> duty taxonomy probes (add vocabulary / reconfirm / stop release)
"""

from __future__ import annotations

import dataclasses
import platform
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from license_expression import ExpressionError, LicenseSymbol, LicenseWithExceptionSymbol

from release_gate.model import (
    ACTION_ZH,
    COMPANY_VOCAB_ID,
    DECLARATION,
    EXCEPTION_KEY,
    INTERNAL_PROJECT_ID,
    LOCAL_ALIAS,
    LOCAL_KEY,
    NEW_EXCEPTION_APPROVAL_ID,
    OLD_APPROVAL_ID,
    PARTNER_PROJECT_ID,
    PLAIN_DECLARATION,
    QUESTION_ID,
    RECHECK_CONTINUES,
    RECHECK_DRIFT,
    RECHECK_POLICY_WITHDRAWN,
    RECHECK_SCOPE_MISMATCH,
    RECHECK_STALE_VOCAB,
    Approval,
    DutyAction,
    GateRunResult,
    ProjectGate,
    RecheckRecord,
    Verdict,
    VocabEntry,
)
from release_gate.policy import classify_denial, evaluate_node
from release_gate.stores import CaseBundle, StateStore
from release_gate.vocabulary import build_licensing, load_vocabulary, register_entry


class GateEngineError(RuntimeError):
    pass


def now_iso(value: Optional[datetime] = None) -> str:
    return (value or datetime.now().astimezone()).isoformat(timespec="seconds")


def environment_info() -> dict[str, str]:
    info: dict[str, str] = {"python": sys.version.split()[0], "platform": platform.platform()}
    try:
        import license_expression

        info["license_expression_file"] = license_expression.__file__ or ""
        info["license_expression_version"] = getattr(license_expression, "__version__", "unknown")
    except Exception as exc:  # pragma: no cover - environment probe
        info["license_expression_error"] = repr(exc)
    try:
        from importlib.metadata import version

        info["license_expression_distribution"] = version("license-expression")
    except Exception:
        info["license_expression_distribution"] = "unknown"
    return info


def resolve_project_vocab(case: CaseBundle, state: StateStore, project: ProjectGate):
    if project.vocabulary_mode == "track-registry":
        return state.load_registry()
    if not project.vocabulary_file:
        raise GateEngineError(f"Project {project.project_id} has pinned vocabulary without file")
    return load_vocabulary(case.vocabulary_path(project.vocabulary_file))


def extract_with_combo(parsed) -> tuple[str, str, str]:
    """Return (canonical, license_key, exception_key) for the single WITH node."""
    combos: list[LicenseWithExceptionSymbol] = []

    def walk(node) -> None:
        if isinstance(node, LicenseWithExceptionSymbol):
            combos.append(node)
            return
        for child in getattr(node, "args", ()):
            walk(child)

    walk(parsed)
    if len(combos) != 1:
        raise GateEngineError(f"Expected exactly one WITH combination, found {len(combos)}")
    combo = combos[0]
    return combo.render("{symbol.key}"), combo.license_symbol.key, combo.exception_symbol.key


def evaluate_expression(
    *,
    project: ProjectGate,
    vocab,
    approvals: list[Approval],
    declaration: str,
    decision_id: str,
    round_label: str,
    evaluated_at: str,
) -> GateRunResult:
    """Pure evaluation of one declaration against one project gate."""
    licensing = build_licensing(vocab)
    parsed = None
    parse_error: Optional[str] = None
    try:
        parsed = licensing.parse(declaration, strict=True)
    except ExpressionError as exc:
        parse_error = f"{type(exc).__name__}: {exc}"

    base = dict(
        decision_id=decision_id,
        round_label=round_label,
        project_id=project.project_id,
        project_name=project.display_name,
        declaration=declaration,
        vocab_id=vocab.vocab_id,
        vocab_version=vocab.version,
        vocab_fingerprint=vocab.fingerprint,
        policy_version=project.policy_version,
        evaluated_at=evaluated_at,
    )

    if parse_error is not None:
        return GateRunResult(
            **base,
            parsed_canonical=None,
            parse_error=parse_error,
            unknown_keys=[],
            units=[],
            verdict=Verdict.PARSE_ERROR.value,
            action=DutyAction.FIX_EXPRESSION.value,
            gate_passed=False,
            blocking_reasons=[parse_error],
            evidence=[],
        )

    parsed_canonical = parsed.render("{symbol.key}") if parsed is not None else None
    unknown_keys = list(licensing.unknown_license_keys(parsed))

    if unknown_keys:
        reason = (
            f"词表 {vocab.vocab_id}@{vocab.version}（{vocab.fingerprint[:19]}…）"
            f"缺少词条：{', '.join(unknown_keys)}；词表判断未通过，授权分支不评估"
        )
        return GateRunResult(
            **base,
            parsed_canonical=parsed_canonical,
            parse_error=None,
            unknown_keys=unknown_keys,
            units=[],
            verdict=Verdict.MISSING_VOCABULARY.value,
            action=project.duty_on_missing_vocab,
            gate_passed=False,
            blocking_reasons=[reason],
            evidence=[],
        )

    evaluation = evaluate_node(parsed, project, approvals, vocab.fingerprint)
    if evaluation.authorized:
        evidence = [
            f"{unit.canonical} 由 {unit.grant_source} 授权"
            for unit in evaluation.units
            if unit.authorized and unit.grant_source
        ]
        return GateRunResult(
            **base,
            parsed_canonical=parsed_canonical,
            parse_error=None,
            unknown_keys=[],
            units=evaluation.units,
            verdict=Verdict.AUTHORIZED.value,
            action=DutyAction.PROCEED.value,
            gate_passed=True,
            blocking_reasons=[],
            evidence=evidence,
        )

    verdict, action = classify_denial(project, evaluation)
    reasons = [unit.reason or "授权评估未通过" for unit in evaluation.blocking_units]
    return GateRunResult(
        **base,
        parsed_canonical=parsed_canonical,
        parse_error=None,
        unknown_keys=[],
        units=evaluation.units,
        verdict=verdict,
        action=action,
        gate_passed=False,
        blocking_reasons=reasons,
        evidence=[],
    )


def run_gate(
    case: CaseBundle,
    state: StateStore,
    project_id: str,
    declaration: str = DECLARATION,
    *,
    round_label: str = "r1",
    now: Optional[datetime] = None,
    persist: bool = True,
) -> GateRunResult:
    project = case.load_project(project_id)
    vocab = resolve_project_vocab(case, state, project)
    approvals = state.load_approvals()
    result = evaluate_expression(
        project=project,
        vocab=vocab,
        approvals=approvals,
        declaration=declaration,
        decision_id=f"DEC-{round_label.upper()}-{project_id}",
        round_label=round_label,
        evaluated_at=now_iso(now),
    )
    if persist:
        state.append_decision(result)
    return result


def register_local_license(
    case: CaseBundle,
    state: StateStore,
    *,
    entry: Optional[VocabEntry] = None,
    now: Optional[datetime] = None,
) -> Any:
    registry = state.load_registry()
    if entry is None:
        entry = VocabEntry(
            key=LOCAL_KEY,
            aliases=(LOCAL_ALIAS,),
            is_exception=False,
            note="值班补登：内部项目自有普通本地标识（FB-20261205-WORK-58481）",
        )
    updated = register_entry(registry, entry)
    state.save_registry(updated)
    return updated


def grant_exception_approval(
    case: CaseBundle,
    state: StateStore,
    *,
    project_id: str = INTERNAL_PROJECT_ID,
    declaration: str = DECLARATION,
    approval_id: str = NEW_EXCEPTION_APPROVAL_ID,
    granted_by: str = "release-duty-oncall",
    now: Optional[datetime] = None,
) -> Approval:
    project = case.load_project(project_id)
    vocab = resolve_project_vocab(case, state, project)
    licensing = build_licensing(vocab)
    parsed = licensing.parse(declaration, strict=True)
    unknown = list(licensing.unknown_license_keys(parsed))
    if unknown:
        raise GateEngineError(
            f"Cannot approve combo while vocabulary still misses {unknown}; "
            "vocabulary acceptance and authorization are separate evidence."
        )
    canonical, license_key, exception_key = extract_with_combo(parsed)
    approval = Approval(
        approval_id=approval_id,
        project_id=project_id,
        grant_kind="exception_combo",
        expression=declaration,
        canonical_expression=canonical,
        license_key=license_key,
        exception_key=exception_key,
        granted_at=now_iso(now),
        granted_by=granted_by,
        status="active",
        vocab_version_at_grant=vocab.version,
        vocab_fingerprint_at_grant=vocab.fingerprint,
        valid_until=None,
        scope_note=(
            "值班人打开的一项 WITH 例外批准：仅覆盖 "
            f"{license_key} WITH {exception_key} 这一规范组合与项目 {project_id}；"
            "不改变词表，也不覆盖其他项目或其他组合。"
        ),
        source="duty-grant",
    )
    state.add_approval(approval)
    return approval


def _recheck_old_approval(case: CaseBundle, state: StateStore, records: list[RecheckRecord]) -> None:
    approvals = state.load_approvals()
    old = next((item for item in approvals if item.approval_id == OLD_APPROVAL_ID), None)
    if old is None:
        return

    project = case.load_project(old.project_id)
    vocab = resolve_project_vocab(case, state, project)
    licensing = build_licensing(vocab)

    status = RECHECK_CONTINUES
    narrative = ""
    details: dict[str, Any] = {
        "approval_id": old.approval_id,
        "recorded_expression": old.expression,
        "vocab_id": vocab.vocab_id,
        "vocab_version": vocab.version,
        "vocab_fingerprint": vocab.fingerprint,
        "recorded_vocab_version": old.vocab_version_at_grant,
    }

    try:
        parsed = licensing.parse(old.expression, strict=True)
        unknown = list(licensing.unknown_license_keys(parsed))
    except ExpressionError as exc:
        parsed = None
        unknown = [f"<parse-error: {exc}>"]

    if unknown:
        status = RECHECK_STALE_VOCAB
        narrative = (
            f"旧批准 {old.approval_id} 记录的 {old.expression!r} 在当前词表 "
            f"{vocab.vocab_id}@{vocab.version} 下仍无法识别（{unknown}）："
            "旧批准不能直接继续，需先补词表并重新确认。"
        )
        details["unknown_keys"] = unknown
    else:
        canonical = parsed.render("{symbol.key}")
        leaves = list(_leaf_symbols(parsed))
        is_plain_single = isinstance(parsed, LicenseSymbol) and len(leaves) == 1
        plain_key = leaves[0].key if is_plain_single else None
        details["current_canonical"] = canonical
        details["current_plain_key"] = plain_key
        drift = plain_key != old.license_key or old.exception_key is not None
        if drift:
            status = RECHECK_DRIFT
            narrative = (
                f"旧批准 {old.approval_id} 台账记录的规范范围是 "
                f"{old.license_key!r}（exception={old.exception_key}），"
                f"但当前词表版本复核解析为 {canonical!r}：规范身份发生漂移，"
                "旧批准不得自动继续，必须按当前版本重新确认。"
            )
        elif plain_key not in project.regular_licenses:
            status = RECHECK_POLICY_WITHDRAWN
            narrative = (
                f"旧批准 {old.approval_id} 的裸标识 {plain_key} 虽仍被当前词表识别，"
                f"但项目 {project.project_id} 的当前常规政策清单已不含该标识："
                "旧批准不能继续，需重新确认授权。"
            )
        else:
            narrative = (
                f"旧批准 {old.approval_id} 用当前词表 {vocab.vocab_id}@{vocab.version}"
                f"（指纹 {vocab.fingerprint[:19]}…）复核通过：同一规范键 "
                f"{plain_key} 仍被识别为普通许可（非例外），且仍在项目常规许可清单内。"
                "结论：该旧批准可以继续，但其范围仅限不带 WITH 例外的裸声明 "
                f"{PLAIN_DECLARATION!r}。"
            )

    records.append(
        RecheckRecord(
            ref_kind="old_approval",
            ref_id=old.approval_id,
            project_id=old.project_id,
            declaration=old.expression,
            status=status,
            prior_verdict=None,
            current_verdict=status,
            changed=status != RECHECK_CONTINUES,
            narrative=narrative,
            details=details,
        )
    )

    # Scope check: can this old plain approval cover the WITH declaration?
    try:
        combo_parsed = licensing.parse(DECLARATION, strict=True)
        _, lic_key, exc_key = extract_with_combo(combo_parsed)
        scope_matches = (
            old.grant_kind == "exception_combo"
            and old.license_key == lic_key
            and old.exception_key == exc_key
        )
    except ExpressionError:
        lic_key, exc_key, scope_matches = LOCAL_KEY, EXCEPTION_KEY, False

    records.append(
        RecheckRecord(
            ref_kind="scope_check",
            ref_id=f"{old.approval_id}::WITH",
            project_id=old.project_id,
            declaration=DECLARATION,
            status=RECHECK_CONTINUES if scope_matches else RECHECK_SCOPE_MISMATCH,
            prior_verdict=None,
            current_verdict=RECHECK_CONTINUES if scope_matches else RECHECK_SCOPE_MISMATCH,
            changed=False,
            narrative=(
                "旧批准范围核对："
                + (
                    f"{old.approval_id} 是匹配 {lic_key} WITH {exc_key} 的例外批准，可覆盖该声明。"
                    if scope_matches
                    else f"{old.approval_id} 是常规裸许可批准（{old.license_key}，无例外），"
                    f"而待发布声明是 {lic_key} WITH {exc_key} 的组合；旧批准不覆盖该组合，"
                    "即使它本身仍可继续用于裸声明，WITH 组合也必须凭打开的例外批准放行。"
                )
            ),
            details={
                "old_grant_kind": old.grant_kind,
                "old_license_key": old.license_key,
                "old_exception_key": old.exception_key,
                "declaration_license_key": lic_key,
                "declaration_exception_key": exc_key,
                "scope_matches": scope_matches,
            },
        )
    )


def _leaf_symbols(node):
    from license_expression import LicenseSymbol

    if isinstance(node, LicenseWithExceptionSymbol):
        yield node.license_symbol
        yield node.exception_symbol
    elif isinstance(node, LicenseSymbol):
        yield node
    else:
        for child in getattr(node, "args", ()):
            yield from _leaf_symbols(child)


def recheck_all(case: CaseBundle, state: StateStore, *, now: Optional[datetime] = None) -> list[RecheckRecord]:
    """Re-evaluate every persisted prior conclusion against the current stores."""
    records: list[RecheckRecord] = []
    evaluated_at = now_iso(now)

    for decision in state.load_decisions():
        project = case.load_project(decision["project_id"])
        vocab = resolve_project_vocab(case, state, project)
        approvals = state.load_approvals()
        current = evaluate_expression(
            project=project,
            vocab=vocab,
            approvals=approvals,
            declaration=decision["declaration"],
            decision_id=f"{decision['decision_id']}-RECHECK",
            round_label=decision.get("round_label", "?"),
            evaluated_at=evaluated_at,
        )
        prior_verdict = decision["verdict"]
        changed = current.verdict != prior_verdict
        if current.verdict == Verdict.MISSING_VOCABULARY.value:
            narrative = (
                f"用当前词表 {vocab.vocab_id}@{vocab.version} 复核上一份结论 "
                f"{decision['decision_id']}：仍缺词条 {current.unknown_keys}，"
                "原“补词表”结论保持有效——该项目门禁绑定的词表快照尚未包含新标识。"
            )
            status = "PRIOR_HELD_MISSING_VOCAB"
        elif prior_verdict == Verdict.MISSING_VOCABULARY.value and (
            current.verdict == Verdict.COMBO_NOT_APPROVED.value
        ):
            narrative = (
                f"切换词表后用当前版本 {vocab.vocab_id}@{vocab.version}（{vocab.fingerprint[:19]}…）"
                f"复核 {decision['decision_id']}：缺失词条 {decision.get('unknown_keys')} 已被登记词表接受，"
                f"声明现在解析为 {current.parsed_canonical!r}；但项目常规许可只覆盖不带例外的表达式，"
                "该 WITH 组合在例外批准打开前判定为“解析通过但组合不获准”。"
                "词表更新只改变识别结论，不赋予组合授权；值班动作从“补词表”转为“重新确认例外”。"
            )
            status = "PRIOR_RESOLVED_TO_COMBO_DENIED"
        elif changed:
            narrative = (
                f"复核 {decision['decision_id']}：结论由 {prior_verdict} 变为 {current.verdict}；"
                f"当前动作 {ACTION_ZH.get(current.action, current.action)}。"
            )
            status = "PRIOR_CHANGED"
        else:
            narrative = f"复核 {decision['decision_id']}：当前结论仍为 {current.verdict}，与上一份一致。"
            status = "PRIOR_HELD"

        records.append(
            RecheckRecord(
                ref_kind="prior_decision",
                ref_id=decision["decision_id"],
                project_id=project.project_id,
                declaration=decision["declaration"],
                status=status,
                prior_verdict=prior_verdict,
                current_verdict=current.verdict,
                changed=changed,
                narrative=narrative,
                details={
                    "vocab_id": vocab.vocab_id,
                    "vocab_version": vocab.version,
                    "vocab_fingerprint": vocab.fingerprint,
                    "parsed_canonical": current.parsed_canonical,
                    "unknown_keys": current.unknown_keys,
                    "action": current.action,
                    "blocking_reasons": current.blocking_reasons,
                },
            )
        )

    _recheck_old_approval(case, state, records)
    state.save_rechecks(records)
    return records


def taxonomy_probes(case: CaseBundle, state: StateStore, *, now: Optional[datetime] = None) -> list[GateRunResult]:
    """Compute the three duty-action branches from the same fixed declaration."""
    ts = now_iso(now)
    approvals = state.load_approvals()

    partner = case.load_project(PARTNER_PROJECT_ID)
    partner_vocab = resolve_project_vocab(case, state, partner)
    probe_add_vocab = evaluate_expression(
        project=partner,
        vocab=partner_vocab,
        approvals=approvals,
        declaration=DECLARATION,
        decision_id="TAXONOMY-1-ADD-VOCAB",
        round_label="taxonomy",
        evaluated_at=ts,
    )

    internal = case.load_project(INTERNAL_PROJECT_ID)
    internal_vocab = resolve_project_vocab(case, state, internal)
    approvals_without_new = [a for a in approvals if a.approval_id != NEW_EXCEPTION_APPROVAL_ID]
    probe_reconfirm = evaluate_expression(
        project=internal,
        vocab=internal_vocab,
        approvals=approvals_without_new,
        declaration=DECLARATION,
        decision_id="TAXONOMY-2-RECONFIRM",
        round_label="taxonomy",
        evaluated_at=ts,
    )

    hard_deny_project = internal.with_combo_policy("hard_deny")
    probe_stop = evaluate_expression(
        project=hard_deny_project,
        vocab=internal_vocab,
        approvals=approvals,
        declaration=DECLARATION,
        decision_id="TAXONOMY-3-STOP",
        round_label="taxonomy",
        evaluated_at=ts,
    )
    return [probe_add_vocab, probe_reconfirm, probe_stop]


@dataclasses.dataclass
class ScenarioReport:
    question_id: str
    generated_at: str
    environment: dict[str, str]
    declaration: str
    plain_declaration: str
    local_key: str
    exception_key: str
    baseline_vocab: dict[str, Any]
    registry_after: dict[str, Any]
    runs: list[GateRunResult]
    rechecks: list[RecheckRecord]
    approvals: list[Approval]
    taxonomy: list[GateRunResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "question_id": self.question_id,
            "generated_at": self.generated_at,
            "environment": self.environment,
            "declaration": self.declaration,
            "plain_declaration": self.plain_declaration,
            "local_key": self.local_key,
            "exception_key": self.exception_key,
            "baseline_vocab": self.baseline_vocab,
            "registry_after": self.registry_after,
            "runs": [run.to_dict() for run in self.runs],
            "rechecks": [record.to_dict() for record in self.rechecks],
            "approvals": [approval.to_dict() for approval in self.approvals],
            "taxonomy": [run.to_dict() for run in self.taxonomy],
        }


def run_demo(
    case_dir: str | Path,
    state_dir: str | Path,
    out_dir: str | Path,
    *,
    reset: bool = True,
    now: Optional[datetime] = None,
) -> ScenarioReport:
    """Execute the complete staged scenario and return the structured report."""
    case = CaseBundle(case_dir)
    state = StateStore(state_dir)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    state.init_from_case(case, force=reset)

    moment = now or datetime.now().astimezone()
    ts = now_iso(moment)

    seed_vocab = load_vocabulary(case.company_seed_path())
    baseline_vocab = {
        "vocab_id": seed_vocab.vocab_id,
        "version": seed_vocab.version,
        "fingerprint": seed_vocab.fingerprint,
        "entry_count": len(seed_vocab.entries),
        "local_key_registered": LOCAL_KEY in seed_vocab.entry_keys(),
    }

    r1_internal = run_gate(
        case, state, INTERNAL_PROJECT_ID, DECLARATION, round_label="r1", now=moment
    )
    r1_partner = run_gate(
        case, state, PARTNER_PROJECT_ID, DECLARATION, round_label="r1", now=moment
    )

    registry_v2 = register_local_license(case, state, now=moment)
    registry_after = {
        "vocab_id": registry_v2.vocab_id,
        "version": registry_v2.version,
        "fingerprint": registry_v2.fingerprint,
        "parent_fingerprint": registry_v2.parent_fingerprint,
        "entry_count": len(registry_v2.entries),
        "local_key_registered": LOCAL_KEY in registry_v2.entry_keys(),
    }

    rechecks = recheck_all(case, state, now=moment)

    new_approval = grant_exception_approval(
        case, state, project_id=INTERNAL_PROJECT_ID, now=moment
    )

    r2_internal = run_gate(
        case, state, INTERNAL_PROJECT_ID, DECLARATION, round_label="r2", now=moment
    )
    r2_partner = run_gate(
        case, state, PARTNER_PROJECT_ID, DECLARATION, round_label="r2", now=moment
    )

    taxonomy = taxonomy_probes(case, state, now=moment)
    approvals = state.load_approvals()

    scenario_report = ScenarioReport(
        question_id=QUESTION_ID,
        generated_at=ts,
        environment=environment_info(),
        declaration=DECLARATION,
        plain_declaration=PLAIN_DECLARATION,
        local_key=LOCAL_KEY,
        exception_key=EXCEPTION_KEY,
        baseline_vocab=baseline_vocab,
        registry_after=registry_after,
        runs=[r1_internal, r1_partner, r2_internal, r2_partner],
        rechecks=rechecks,
        approvals=approvals,
        taxonomy=taxonomy,
    )

    # Persist the consolidated report so every run leaves inspectable artifacts.
    from release_gate.report import write_markdown_report
    from release_gate.stores import write_json

    write_json(out / "demo-report.json", scenario_report.to_dict())
    write_markdown_report(scenario_report, out)
    return scenario_report
