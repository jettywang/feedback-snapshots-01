"""Identity-aware reconciliation and safe recovery planning.

This module is the safety core.  Stock ``pipenv clean`` decides removal from
canonical *names* only (``pipenv/routines/clean.py`` builds
``installed_package_names`` and the lock-section name set, then runs
``pip uninstall <name> -y``).  After an interrupted run with lost receipts the
resume decision must instead be made per install *identity* against the three
evidence bases: Pipfile.lock approvals, the current interpreter inventory and
actual distribution source evidence.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .approval import ApprovalRegistry
from .model import (
    BAD_PACKAGES,
    Approval,
    Classification,
    Decision,
    InstalledDist,
    LockBasis,
    Verdict,
    canonical_name,
    normalize_hash,
)


# ---------------------------------------------------------------------------
# Classification of one observed distribution
# ---------------------------------------------------------------------------

def classify_dist(
    dist: InstalledDist,
    lock: LockBasis | None,
    registry: ApprovalRegistry,
) -> Classification:
    """Classify one current instance against lock + approval registry."""
    if dist.canonical in BAD_PACKAGES:
        return Classification(
            dist=dist,
            verdict=Verdict.BUILTIN_PROTECTED.value,
            decision=Decision.KEEP_BUILTIN.value,
            reasons=[
                "pipenv clean 在名称差集阶段显式忽略 BAD_PACKAGES"
                "（pipenv/utils/dependencies.py: BAD_PACKAGES；pipenv/routines/clean.py:41-45）"
            ],
        )

    approval = registry.match(dist)
    if approval is not None:
        return Classification(
            dist=dist,
            verdict=Verdict.APPROVED_CURRENT.value,
            decision=Decision.KEEP_APPROVED.value,
            reasons=[
                f"当前安装身份与批准 {approval.approval_id} 完全一致"
                "（规范化名称+精确版本+来源身份+制品哈希）"
            ],
            approval=approval,
            lock_entries=(lock.entries_for(dist.canonical) if lock else []),
        )

    lock_entries = lock.entries_for(dist.canonical) if lock else []
    lock_versions = {entry.version for entry in lock_entries}
    lock_hashes = lock.lock_hashes(dist.canonical) if lock else set()
    source = dist.source
    source_revoked = registry.is_revoked_source(source.source_id)
    digest = normalize_hash(source.sha256)
    source_approval = registry.source_approval_for(source.source_id) if hasattr(
        registry, "source_approval_for"
    ) else None

    # --- Name present in the lock -----------------------------------------
    if lock_entries:
        if dist.version not in lock_versions:
            gap = [
                f"version-gap: observed {dist.version} / approved {sorted(lock_versions)}",
                "patch-gap: 当前版本不含锁批准补丁基线",
            ]
            if source_revoked:
                return Classification(
                    dist, Verdict.NONCOMPLIANT_OLD_VERSION.value,
                    Decision.REMOVE_NONCOMPLIANT.value,
                    reasons=[
                        f"版本 {dist.version} 不在锁批准版本 {sorted(lock_versions)} 内，"
                        f"且来源 {source.source_id or source.url} 已被补丁基线吊销"
                    ],
                    patch_gap=gap, lock_entries=lock_entries,
                )
            if not source.direct_url_present or source.kind == "unknown":
                return Classification(
                    dist, Verdict.SOURCE_EVIDENCE_MISSING.value,
                    Decision.HOLD_REAPPROVAL.value,
                    reasons=[
                        f"版本落后（{dist.version} -> {sorted(lock_versions)}）但缺少来源证据，"
                        "无法证明旧实例身份，禁止按名称卸载"
                    ],
                    patch_gap=gap, lock_entries=lock_entries,
                )
            return Classification(
                dist, Verdict.UNREGISTERED_SOURCE.value,
                Decision.HOLD_REAPPROVAL.value,
                reasons=[
                    f"版本落后且来源 {source.source_id or source.url} 未在吊销清单/批准注册表中；"
                    "可能应走升级（pipenv sync）而非卸载，需基线确认"
                ],
                patch_gap=gap, lock_entries=lock_entries,
            )

        # Same version as a locked entry, but the identity did not match an approval.
        gap = [
            f"source-binding-gap: 版本 {dist.version} 虽与锁一致，"
            "但当前来源身份/哈希不匹配任何批准绑定"
        ]
        if not source.direct_url_present or source.kind == "unknown":
            return Classification(
                dist, Verdict.SOURCE_EVIDENCE_MISSING.value,
                Decision.HOLD_REAPPROVAL.value,
                reasons=[
                    "同名同版本但读不到 direct_url/来源证据；"
                    "无法区分被吊销旧构建与合法新装实例，转人工复核"
                ],
                patch_gap=gap, lock_entries=lock_entries,
            )
        if source_revoked:
            hash_note = ""
            if digest and lock_hashes and digest not in lock_hashes:
                hash_note = "；制品哈希与 Pipfile.lock 批准哈希不同"
            return Classification(
                dist, Verdict.SOURCE_REVOKED_SAME_VERSION.value,
                Decision.REMOVE_NONCOMPLIANT.value,
                reasons=[
                    "同名同版本，但实际来源属于已吊销源"
                    f"（{source.source_id or source.url}）{hash_note}；"
                    "这是与批准新构建不同的安装身份，仍确定不合规"
                ],
                patch_gap=gap, lock_entries=lock_entries,
            )
        if digest and lock_hashes and digest not in lock_hashes:
            return Classification(
                dist, Verdict.UNREGISTERED_SOURCE.value,
                Decision.HOLD_REAPPROVAL.value,
                reasons=[
                    "同名同版本但制品哈希与锁批准哈希不一致，且来源不在批准绑定内；"
                    "可能是另一来源的同名构建，需重新批准后才能处置"
                ],
                patch_gap=gap, lock_entries=lock_entries,
            )
        return Classification(
            dist, Verdict.UNREGISTERED_SOURCE.value,
            Decision.HOLD_REAPPROVAL.value,
            reasons=[
                "同名同版本但来源身份未绑定到批准记录；在批准映射补齐前保持不动"
            ],
            patch_gap=gap, lock_entries=lock_entries,
        )

    # --- Name absent from every lock section (pipenv clean target set) ------
    if not source.direct_url_present or source.kind == "unknown" or not source.source_id:
        return Classification(
            dist, Verdict.SOURCE_EVIDENCE_MISSING.value,
            Decision.HOLD_REAPPROVAL.value,
            reasons=[
                "该名称不属于任何锁 section（clean 的多余包候选），但缺少可核验来源证据；"
                "按身份优先原则转人工，不按名称直接卸载"
            ],
            patch_gap=["not-in-lock: Pipfile.lock 任何 section 均无此名称"],
        )
    if source_revoked:
        return Classification(
            dist, Verdict.EXTRANEOUS_UNAPPROVED.value,
            Decision.REMOVE_NONCOMPLIANT.value,
            reasons=[
                "不在 Pipfile.lock 中（多余分发）且来源已被补丁基线吊销，"
                "业务上确定不合规，可执行身份限定卸载"
            ],
            patch_gap=["not-in-lock", f"source-revoked: {source.source_id}"],
        )
    if source_approval is not None:
        return Classification(
            dist, Verdict.UNREGISTERED_SOURCE.value,
            Decision.HOLD_REAPPROVAL.value,
            reasons=[
                f"名称不在锁中但来源 {source.source_id} 存在批准记录 "
                f"{source_approval.approval_id}（批准的是 {source_approval.name}=={source_approval.version}）；"
                "疑似遗留依赖或来源复用，需确认归属"
            ],
            patch_gap=["not-in-lock", "source-approved-but-name-unlocked"],
        )
    return Classification(
        dist, Verdict.EXTRANEOUS_UNAPPROVED.value,
        Decision.HOLD_REAPPROVAL.value,
        reasons=[
            "不在锁中且来源未列入批准注册表（也未在吊销清单）；"
            "保守起见先取证并走重新批准/纳入基线流程，再决定清除"
        ],
        patch_gap=["not-in-lock", f"source-unregistered: {source.source_id}"],
    )


# ---------------------------------------------------------------------------
# Lost-receipt ledger reconstruction
# ---------------------------------------------------------------------------

@dataclass
class LedgerIntent:
    intent_id: str
    sequence: int
    env_id: str
    name: str
    target_fp: str
    identity: dict[str, Any]
    argv: list[str]
    issued_at: str | None = None

    @classmethod
    def from_issued_event(cls, event: dict[str, Any]) -> "LedgerIntent":
        request = event.get("request") or {}
        identity = request.get("identity") or {}
        return cls(
            intent_id=event.get("intent_id") or request.get("action_id") or "INT-?",
            sequence=int(event.get("seq") or request.get("sequence") or 0),
            env_id=request.get("env_id") or identity.get("env_id") or "",
            name=canonical_name(request.get("name") or identity.get("name") or ""),
            target_fp=request.get("target_fp") or identity.get("fp") or "",
            identity=identity,
            argv=list(request.get("argv") or []),
            issued_at=event.get("ts"),
        )


def load_pending_intents(journal_path: str | Path) -> list[LedgerIntent]:
    """Reconstruct uninstall intents that were issued but never receipted.

    The recording uninstaller writes one JSON event per line: ``issued`` then
    optional ``applied`` then ``receipt``/``receipt_lost``.  An ``issued``
    event without a matching ``receipt`` is a lost-receipt intent.
    """
    path = Path(journal_path)
    if not path.exists():
        return []
    issued: dict[str, dict[str, Any]] = {}
    receipted: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        event = json.loads(line)
        intent_id = event.get("intent_id") or (event.get("request") or {}).get("action_id")
        if event.get("event") == "issued":
            issued[intent_id] = event
        elif event.get("event") == "receipt":
            receipted.add(intent_id)
    pending = [
        LedgerIntent.from_issued_event(event)
        for intent_id, event in issued.items()
        if intent_id not in receipted
    ]
    pending.sort(key=lambda item: (item.sequence, item.intent_id))
    return pending


@dataclass
class IntentResolution:
    intent: LedgerIntent
    outcome: str
    decision: str
    reasons: list[str] = field(default_factory=list)
    current: InstalledDist | None = None
    approval: Approval | None = None
    classification: Classification | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_id": self.intent.intent_id,
            "name": self.intent.name,
            "target_fp": self.intent.target_fp,
            "env_id": self.intent.env_id,
            "outcome": self.outcome,
            "decision": self.decision,
            "reasons": self.reasons,
            "current_fp": self.current.fp if self.current else None,
            "current_identity": self.current.identity_snapshot() if self.current else None,
            "approval_id": self.approval.approval_id if self.approval else None,
            "argv": self.intent.argv,
        }


def reconcile_intent(
    intent: LedgerIntent,
    inventory: Any,
    lock: LockBasis | None,
    registry: ApprovalRegistry,
) -> IntentResolution:
    """Determine what actually happened after a lost uninstall receipt."""
    if inventory.env.env_id != intent.env_id or (
        intent.identity.get("prefix") and inventory.env.prefix != intent.identity["prefix"]
    ):
        return IntentResolution(
            intent=intent,
            outcome=Verdict.ENV_TARGET_MISMATCH.value,
            decision=Decision.BLOCK_ENV_MISMATCH.value,
            reasons=[
                f"台账目标环境 {intent.env_id}（{intent.identity.get('prefix')}）"
                f"与当前盘点环境 {inventory.env.env_id}（{inventory.env.prefix}）不一致；"
                "切换解释器后不得沿用旧台账"
            ],
        )

    current_dists = inventory.by_name(intent.name)
    if not current_dists:
        return IntentResolution(
            intent=intent,
            outcome=Verdict.OLD_INSTANCE_GONE.value,
            decision=Decision.CLOSE_GONE.value,
            reasons=[
                f"复查目标环境中已无 {intent.name} 任何分发：旧实例确已消失，"
                "失回执仅为回执丢失，处置闭环"
            ],
        )

    exact = next((dist for dist in current_dists if dist.fp == intent.target_fp), None)
    if exact is not None:
        classification = classify_dist(exact, lock, registry)
        return IntentResolution(
            intent=intent,
            outcome=Verdict.OLD_IDENTITY_RESIDUAL.value,
            decision=Decision.REUNINSTALL_RESIDUAL.value,
            reasons=[
                "精确身份指纹仍在：旧实例未被卸载（或卸载未生效），"
                "属于仍有不明残留中的‘可确认旧残留’，可按身份重新发出卸载并复查"
            ],
            current=exact,
            classification=classification,
        )

    for dist in current_dists:
        approval = registry.match(dist)
        if approval is not None:
            return IntentResolution(
                intent=intent,
                outcome=Verdict.REPLACED_BY_APPROVED.value,
                decision=Decision.PROTECT_REPLACED.value,
                reasons=[
                    f"同名 {intent.name}=={dist.version} 当前实例身份匹配批准 "
                    f"{approval.approval_id}（来源 {dist.source.source_id}，哈希 {dist.source.sha256}）；"
                    "旧实例已被另一进程从已批准来源原位替换，旧卸载意图必须作废，禁止再按名称卸载"
                ],
                current=dist,
                approval=approval,
            )

    other = current_dists[0]
    classification = classify_dist(other, lock, registry)
    return IntentResolution(
        intent=intent,
        outcome=Verdict.RESIDUAL_OTHER_IDENTITY.value,
        decision=Decision.HOLD_REAPPROVAL.value,
        reasons=[
            "同名分发存在但身份指纹与台账目标不同，且不匹配任何批准；"
            "无法确认它是旧残留还是新来源实例，冻结并取证，转重新批准"
        ],
        current=other,
        classification=classification,
    )


# ---------------------------------------------------------------------------
# Recovery plan
# ---------------------------------------------------------------------------

def annotate_duplicates(inventory: Any, classifications: list[Classification]) -> list[Classification]:
    """Downgrade removal decisions when one normalized name has multiple
    metadata instances in the target environment (ambiguous name-scoped
    uninstall).  Approved instances stay protected; the others go to hold."""
    locations: dict[str, list[str]] = {}
    for dist in inventory.dists:
        locations.setdefault(dist.canonical, []).append(
            dist.dist_info or dist.source.url or dist.name
        )
    for item in classifications:
        sites = locations.get(item.dist.canonical, [])
        if len(sites) > 1:
            warning = (
                f"目标环境中规范化名 `{item.dist.canonical}` 存在 {len(sites)} 个分发元数据实例"
                f"（{ '；'.join(sites)[:180] }）；裸名称卸载无法确定作用对象"
            )
            if warning not in item.reasons:
                item.reasons.insert(0, warning)
            if item.decision == Decision.REMOVE_NONCOMPLIANT.value:
                item.verdict = Verdict.DUPLICATE_IDENTITY.value
                item.decision = Decision.HOLD_REAPPROVAL.value
                item.reasons.insert(1, "身份歧义：冻结并核对后再处置，不按名称卸载")
    return classifications


@dataclass
class Action:
    action_id: str
    kind: str  # reuninstall_residual | remove_noncompliant
    env_id: str
    name: str
    target_fp: str
    identity: dict[str, Any]
    argv: list[str]
    reason_codes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "kind": self.kind,
            "env_id": self.env_id,
            "name": self.name,
            "target_fp": self.target_fp,
            "argv": self.argv,
            "reason_codes": self.reason_codes,
            "identity": self.identity,
        }


@dataclass
class RecoveryPlan:
    env_id: str
    findings: list[Classification]
    resolutions: list[IntentResolution]
    actions: list[Action]
    protected: list[Classification]
    holds: list[Classification]
    sync_requirements: list[dict[str, Any]]
    env_blocks: list[IntentResolution]

    @property
    def blocked(self) -> bool:
        return bool(self.env_blocks)

    def action_names(self) -> list[str]:
        return [action.name for action in self.actions]

    def to_dict(self) -> dict[str, Any]:
        return {
            "env_id": self.env_id,
            "blocked": self.blocked,
            "actions": [action.to_dict() for action in self.actions],
            "protected": [item.to_row() for item in self.protected],
            "holds": [item.to_row() for item in self.holds],
            "sync_requirements": self.sync_requirements,
            "env_blocks": [item.to_dict() for item in self.env_blocks],
            "intent_resolutions": [item.to_dict() for item in self.resolutions],
            "findings": [item.to_row() for item in self.findings],
        }


def build_recovery_plan(
    inventory: Any,
    lock: LockBasis | None,
    registry: ApprovalRegistry,
    pending_intents: list[LedgerIntent] | None = None,
    pip_runner: str | None = None,
    sync_command: str | None = None,
) -> RecoveryPlan:
    """Build the identity-gated recovery plan from current state.

    The plan never replays old argv blindly: every action targets a current
    fingerprint that classifies as deterministically non-compliant.
    """
    from .uninstaller import build_uninstall_argv

    findings = [classify_dist(dist, lock, registry) for dist in inventory.dists]
    annotate_duplicates(inventory, findings)
    findings_by_fp = {item.dist.fp: item for item in findings}

    resolutions: list[IntentResolution] = []
    env_blocks: list[IntentResolution] = []
    residual_fps: set[str] = set()
    if pending_intents:
        for intent in pending_intents:
            resolution = reconcile_intent(intent, inventory, lock, registry)
            resolutions.append(resolution)
            if resolution.outcome == Verdict.ENV_TARGET_MISMATCH.value:
                env_blocks.append(resolution)
            elif resolution.outcome == Verdict.OLD_IDENTITY_RESIDUAL.value and resolution.current:
                residual_fps.add(resolution.current.fp)

    actions: list[Action] = []
    seen_fps: set[str] = set()

    def add_action(classification: Classification, kind: str, action_id: str,
                   reason_codes: list[str]) -> None:
        dist = classification.dist
        if dist.fp in seen_fps:
            return
        seen_fps.add(dist.fp)
        argv = build_uninstall_argv(
            inventory.env.python_executable, dist.canonical, pip_runner=pip_runner
        )
        actions.append(
            Action(
                action_id=action_id,
                kind=kind,
                env_id=inventory.env.env_id,
                name=dist.canonical,
                target_fp=dist.fp,
                identity=dist.identity_snapshot(),
                argv=argv,
                reason_codes=reason_codes + classification.patch_gap,
            )
        )

    # 1) Lost-receipt residuals first, in ledger sequence order.
    residual_index = 0
    for resolution in resolutions:
        if resolution.outcome != Verdict.OLD_IDENTITY_RESIDUAL.value:
            continue
        classification = resolution.classification or findings_by_fp.get(
            resolution.current.fp if resolution.current else ""
        )
        if classification is None or classification.decision != Decision.REMOVE_NONCOMPLIANT.value:
            continue
        residual_index += 1
        add_action(
            classification,
            kind="reuninstall_residual",
            action_id=f"ACT-RESIDUAL-{residual_index:03d}-{resolution.intent.intent_id}",
            reason_codes=[f"ledger:{resolution.intent.intent_id}", "lost-receipt-residual"],
        )

    # 2) Fresh full-state sweep: any currently deterministically non-compliant
    #    instance not already covered (this continues the interrupted batch).
    sweep_index = 0
    for classification in sorted(findings, key=lambda item: item.dist.canonical):
        if classification.decision != Decision.REMOVE_NONCOMPLIANT.value:
            continue
        if classification.dist.fp in seen_fps:
            continue
        sweep_index += 1
        add_action(
            classification,
            kind="remove_noncompliant",
            action_id=f"ACT-SWEEP-{sweep_index:03d}-{classification.dist.canonical}",
            reason_codes=["fresh-state-sweep"],
        )

    protected = [
        item for item in findings
        if item.decision in (Decision.KEEP_APPROVED.value, Decision.KEEP_BUILTIN.value)
    ]
    holds = [
        item for item in findings
        if item.decision == Decision.HOLD_REAPPROVAL.value
    ]

    # 3) Lock-approved versions missing at an approved identity -> sync gap.
    sync_requirements: list[dict[str, Any]] = []
    if lock is not None:
        approved_fps_names = {
            dist.canonical
            for dist in inventory.dists
            if registry.match(dist) is not None
        }
        seen_sections: set[tuple[str, str]] = set()
        for canonical, entries in lock.entries.items():
            if canonical in approved_fps_names:
                continue
            for entry in entries:
                key = (canonical, entry.version)
                if key in seen_sections:
                    continue
                seen_sections.add(key)
                sync_requirements.append(
                    {
                        "name": canonical,
                        "locked_version": entry.version,
                        "section": entry.section,
                        "command": sync_command
                        or f"{inventory.env.python_executable} -m pipenv sync --dev",
                        "reason": "清理后锁批准版本在目标环境缺少批准身份实例，需按锁补齐",
                    }
                )

    return RecoveryPlan(
        env_id=inventory.env.env_id,
        findings=findings,
        resolutions=resolutions,
        actions=actions,
        protected=protected,
        holds=holds,
        sync_requirements=sync_requirements,
        env_blocks=env_blocks,
    )
