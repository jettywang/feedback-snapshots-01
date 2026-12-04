"""Core domain model for the release gate duty prototype.

The model is deliberately plain dataclasses plus string constants so that every
record can be serialized to JSON and re-read by a later process (the gate
stores vocabulary, policy and approval evidence in separate files).
"""

from __future__ import annotations

import dataclasses
import enum
from typing import Any, Optional


# --- Scenario constants (the single fixed declaration under test) -----------

QUESTION_ID = "FB-20261205-WORK-58481"

LOCAL_KEY = "ACME-LOCAL-EULA-1.0"
LOCAL_ALIAS = "ACME Local EULA 1.0"
EXCEPTION_KEY = "Classpath-exception-2.0"

#: The declaration exercised against both project gates in every round.
DECLARATION = f"{LOCAL_KEY} WITH {EXCEPTION_KEY}"
#: The same local identifier as a bare (no-exception) expression.
PLAIN_DECLARATION = LOCAL_KEY

COMPANY_VOCAB_ID = "company-registry"
COMPANY_VOCAB_SEED = "vocabulary/company-registry-v1.json"
PARTNER_VOCAB_ID = "partner-vocab-2026-11"
PARTNER_VOCAB_FILE = "vocabulary/partner-vocab-2026-11.json"

INTERNAL_PROJECT_ID = "internal-acme"
PARTNER_PROJECT_ID = "partner-co"

OLD_APPROVAL_ID = "APR-2025-1107-OLD"
NEW_EXCEPTION_APPROVAL_ID = "APR-2026-1205-WITH"


class Verdict(str, enum.Enum):
    """Gate verdict after vocabulary and authorization evaluation."""

    MISSING_VOCABULARY = "MISSING_VOCABULARY"
    PARSE_ERROR = "PARSE_ERROR"
    COMBO_NOT_APPROVED = "COMBO_NOT_APPROVED"
    PLAIN_NOT_AUTHORIZED = "PLAIN_NOT_AUTHORIZED"
    AUTHORIZED = "AUTHORIZED"


class DutyAction(str, enum.Enum):
    """What the on-call person should do next."""

    ADD_VOCABULARY = "ADD_VOCABULARY"
    RECONFIRM_EXCEPTION = "RECONFIRM_EXCEPTION"
    STOP_RELEASE = "STOP_RELEASE"
    PROCEED = "PROCEED"
    FIX_EXPRESSION = "FIX_EXPRESSION"


#: Stable Chinese labels used by the terminal report and dashboard.
VERDICT_ZH: dict[str, str] = {
    Verdict.MISSING_VOCABULARY.value: "仍缺词条：词表不能识别该标识",
    Verdict.PARSE_ERROR.value: "声明语法或 WITH 角色错误",
    Verdict.COMBO_NOT_APPROVED.value: "解析通过，但 WITH 组合未获准",
    Verdict.PLAIN_NOT_AUTHORIZED.value: "解析通过，但裸许可不在项目授权范围",
    Verdict.AUTHORIZED.value: "词表与项目授权均通过",
}

ACTION_ZH: dict[str, str] = {
    DutyAction.ADD_VOCABULARY.value: "补词表：登记缺失词条并切换当前词表后复核重跑",
    DutyAction.RECONFIRM_EXCEPTION.value: "重新确认：取得/核对 WITH 例外批准后再跑",
    DutyAction.STOP_RELEASE.value: "停止发布：项目策略明示禁止该组合",
    DutyAction.PROCEED.value: "放行：门禁通过，可进入发布",
    DutyAction.FIX_EXPRESSION.value: "修正声明：按许可证表达式语法改写",
}

#: Recheck statuses for prior conclusions / old approvals.
RECHECK_CONTINUES = "OLD_APPROVAL_CONTINUES"
RECHECK_STALE_VOCAB = "OLD_APPROVAL_STALE_VOCAB"
RECHECK_DRIFT = "OLD_APPROVAL_DRIFT"
RECHECK_POLICY_WITHDRAWN = "OLD_APPROVAL_POLICY_WITHDRAWN"
RECHECK_SCOPE_MISMATCH = "SCOPE_MISMATCH"
PRIOR_RECHECK_RESOLVED = "PRIOR_CONCLUSION_RECHECKED"


@dataclasses.dataclass(frozen=True)
class VocabEntry:
    key: str
    aliases: tuple[str, ...] = ()
    is_exception: bool = False
    is_deprecated: bool = False
    note: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Vocabulary:
    vocab_id: str
    version: str
    entries: list[VocabEntry]
    source_path: Optional[str] = None
    parent_fingerprint: Optional[str] = None
    released_at: Optional[str] = None

    @property
    def fingerprint(self) -> str:
        from release_gate.vocabulary import fingerprint_entries

        return fingerprint_entries(self.entries)

    def entry_keys(self) -> set[str]:
        return {entry.key for entry in self.entries}

    def to_dict(self) -> dict[str, Any]:
        return {
            "vocab_id": self.vocab_id,
            "version": self.version,
            "released_at": self.released_at,
            "parent_fingerprint": self.parent_fingerprint,
            "fingerprint": self.fingerprint,
            "entries": [entry.to_dict() for entry in self.entries],
        }


@dataclasses.dataclass(frozen=True)
class ProjectGate:
    project_id: str
    display_name: str
    kind: str  # "internal" | "partner"
    vocabulary_ref: str
    # "track-registry" -> runtime company registry (mutated by registration)
    # "pinned-file"    -> fixed vocabulary file shipped with the project gate
    vocabulary_mode: str
    vocabulary_file: Optional[str]
    seed_vocabulary_file: Optional[str]
    policy_version: str
    regular_licenses: tuple[str, ...]
    regular_scope_note: str
    # "approval_required" | "hard_deny"
    exception_combo_policy: str
    duty_on_missing_vocab: str = DutyAction.ADD_VOCABULARY.value
    duty_on_combo_denied: str = DutyAction.RECONFIRM_EXCEPTION.value
    duty_on_hard_deny: str = DutyAction.STOP_RELEASE.value

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProjectGate":
        return cls(
            project_id=data["project_id"],
            display_name=data["display_name"],
            kind=data.get("kind", "project"),
            vocabulary_ref=data["vocabulary_ref"],
            vocabulary_mode=data["vocabulary_mode"],
            vocabulary_file=data.get("vocabulary_file"),
            seed_vocabulary_file=data.get("seed_vocabulary_file"),
            policy_version=data["policy_version"],
            regular_licenses=tuple(data.get("regular_licenses", [])),
            regular_scope_note=data.get("regular_scope_note", ""),
            exception_combo_policy=data.get("exception_combo_policy", "approval_required"),
            duty_on_missing_vocab=data.get(
                "duty_on_missing_vocab", DutyAction.ADD_VOCABULARY.value
            ),
            duty_on_combo_denied=data.get(
                "duty_on_combo_denied", DutyAction.RECONFIRM_EXCEPTION.value
            ),
            duty_on_hard_deny=data.get("duty_on_hard_deny", DutyAction.STOP_RELEASE.value),
        )

    def with_combo_policy(self, policy: str) -> "ProjectGate":
        """Return a copy with a different exception policy (taxonomy probe)."""
        return dataclasses.replace(self, exception_combo_policy=policy)


@dataclasses.dataclass
class Approval:
    approval_id: str
    project_id: str
    # "regular_license" (bare expression) | "exception_combo" (WITH pair)
    grant_kind: str
    expression: str
    canonical_expression: str
    license_key: Optional[str]
    exception_key: Optional[str]
    granted_at: str
    granted_by: str
    status: str = "active"  # active | revoked | expired
    vocab_version_at_grant: Optional[str] = None
    vocab_fingerprint_at_grant: Optional[str] = None
    valid_until: Optional[str] = None
    scope_note: Optional[str] = None
    source: str = "ledger"

    def matches_combo(self, project_id: str, license_key: str, exception_key: str) -> bool:
        return (
            self.status == "active"
            and self.project_id == project_id
            and self.grant_kind == "exception_combo"
            and self.license_key == license_key
            and self.exception_key == exception_key
        )

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Approval":
        fields = {f.name for f in dataclasses.fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in fields})


@dataclasses.dataclass
class UnitDecision:
    """Authorization result for one leaf symbol or WITH combo."""

    unit_kind: str  # "plain" | "with_combo"
    canonical: str
    license_key: str
    exception_key: Optional[str]
    recognized: bool
    authorized: bool
    grant_source: Optional[str] = None
    reason: Optional[str] = None
    approval_fingerprint_match: Optional[bool] = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "UnitDecision":
        fields = {f.name for f in dataclasses.fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in fields})


@dataclasses.dataclass
class GateRunResult:
    decision_id: str
    round_label: str
    project_id: str
    project_name: str
    declaration: str
    vocab_id: str
    vocab_version: str
    vocab_fingerprint: str
    policy_version: str
    parsed_canonical: Optional[str]
    parse_error: Optional[str]
    unknown_keys: list[str]
    units: list[UnitDecision]
    verdict: str
    action: str
    gate_passed: bool
    blocking_reasons: list[str]
    evidence: list[str]
    evaluated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "round_label": self.round_label,
            "project_id": self.project_id,
            "project_name": self.project_name,
            "declaration": self.declaration,
            "vocab_id": self.vocab_id,
            "vocab_version": self.vocab_version,
            "vocab_fingerprint": self.vocab_fingerprint,
            "policy_version": self.policy_version,
            "parsed_canonical": self.parsed_canonical,
            "parse_error": self.parse_error,
            "unknown_keys": self.unknown_keys,
            "units": [unit.to_dict() for unit in self.units],
            "verdict": self.verdict,
            "action": self.action,
            "gate_passed": self.gate_passed,
            "blocking_reasons": self.blocking_reasons,
            "evidence": self.evidence,
            "evaluated_at": self.evaluated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "GateRunResult":
        fields = {f.name for f in dataclasses.fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in fields}
        kwargs["units"] = [UnitDecision.from_dict(unit) for unit in data.get("units", [])]
        return cls(**kwargs)


@dataclasses.dataclass
class RecheckRecord:
    ref_kind: str  # "prior_decision" | "old_approval" | "scope_check"
    ref_id: str
    project_id: str
    declaration: str
    status: str
    prior_verdict: Optional[str]
    current_verdict: Optional[str]
    changed: bool
    narrative: str
    details: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)
