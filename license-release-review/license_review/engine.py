"""Review engine: packaging read path -> correlated findings -> internal rule verdict.

Pipeline for one artifact metadata document:

1. ``packaging.metadata.parse_email`` performs the *raw* RFC 822 header parse and
   routes recognized single fields into ``raw`` and repeated / unknown /
   unformattable headers into ``unparsed``.
2. ``packaging.metadata.Metadata.from_email(validate=True)`` performs packaging's
   structured validation, including the per-``Metadata-Version`` field gate
   (``License-Expression`` was introduced in Core Metadata 2.4).
3. ``packaging.licenses.canonicalize_license_expression`` produces the normalized
   SPDX expression for every structured expression claim.
4. The internal rule set (``RULE_SET_ID``) turns these correlated facts into
   per-declaration decisions and an aggregated artifact verdict.

The rule set is deliberately strict about evidence channels: a normalized string
that merely looks like the approved expression is never enough for a free-text
``License`` header or for an unresolved repeated header.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any

import packaging.metadata as packaging_metadata
from packaging.licenses import InvalidLicenseExpression, canonicalize_license_expression
from packaging.metadata import Metadata, parse_email

from ._bootstrap import PROTOTYPE_DIR
from .headers import HeaderOccurrence, index_headers
from .sources import load_artifact_source


def _display_label(path_like: str | Path) -> str:
    """Portable label for prose/reports: path relative to the prototype root."""
    try:
        return Path(str(path_like)).resolve().relative_to(PROTOTYPE_DIR).as_posix()
    except (ValueError, OSError):
        return str(path_like)

RULE_SET_ID = "internal-license-approval-rules/v1"

#: Decision vocabulary for a single declaration finding.
DECISION_REUSE = "reuse_approval"
DECISION_MANUAL = "manual_confirm"
DECISION_NEW_APPROVAL = "new_approval_required"

#: Aggregated artifact verdicts.
VERDICT_REUSE_APPROVED = "reuse_approved"
VERDICT_MANUAL_REVIEW = "manual_review"
VERDICT_NO_LICENSE_CLAIM = "no_license_claim"

#: Internal rule reason codes (stable identifiers used by reports and tests).
REASON_STRUCTURED_MATCH = "structured_expression_matches_ticket"
REASON_STRUCTURED_OUTSIDE_TICKET = "structured_expression_outside_ticket"
REASON_EXPRESSION_UNPARSEABLE = "license_expression_unparseable"
REASON_VERSION_GATE = "license_expression_metadata_version_gate"
REASON_PACKAGING_FIELD_ERROR = "packaging_field_validation_error"
REASON_FREE_TEXT_LICENSE = "free_text_license_requires_manual_confirmation"
REASON_DUPLICATE_HEADER = "duplicate_single_value_header_unparsed"
REASON_UNPARSED_HEADER = "unparsed_header_requires_manual_confirmation"
REASON_UNRECOGNIZED_HEADER = "unrecognized_header_requires_manual_confirmation"
REASON_PACKAGING_ERROR = "packaging_validation_error"

#: ``License-Expression`` is gated at Core Metadata 2.4; read the gate version
#: straight from packaging's own validator descriptor so the prototype follows
#: the checkout's current read path instead of hard-coding a stale constant.
LICENSE_EXPRESSION_ADDED: str = Metadata.__dict__["license_expression"].added

_EMAIL_TO_RAW_MAPPING: dict[str, str] = packaging_metadata._EMAIL_TO_RAW_MAPPING
_VALID_METADATA_VERSIONS: tuple[str, ...] = tuple(
    getattr(packaging_metadata, "_VALID_METADATA_VERSIONS", ())
)


class ReviewError(ValueError):
    """Raised when an approval ticket or batch manifest is unusable."""


@dataclasses.dataclass
class Evidence:
    """Exact back-reference from a conclusion to a raw header occurrence."""

    source_file: str
    artifact_id: str
    artifact_kind: str | None
    archive: str | None
    metadata_member: str | None
    commit: str | None
    header_name: str | None
    header_original_name: str | None
    header_ordinal: int | None
    line_start: int | None
    line_end: int | None
    raw_header_block: str | None
    raw_value: str | None
    routing: str | None

    def location(self) -> str:
        if self.line_start is None:
            return self.source_file
        return f"{self.source_file}:{self.line_start}"


@dataclasses.dataclass
class Finding:
    finding_id: str
    declaration_kind: str
    decision: str
    reason_code: str
    summary: str
    rule_basis: str
    raw_value: str | None
    normalized_expression: str | None
    metadata_version: str | None
    required_metadata_version: str | None
    packaging_errors: list[dict[str, str]]
    evidence: Evidence
    related_values: list[str] = dataclasses.field(default_factory=list)
    upgrade_hint: dict[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ArtifactReview:
    artifact_id: str
    spec: dict[str, Any]
    source_file: str
    source_text: str
    sha256: str
    metadata_version: str | None
    metadata_version_valid: bool
    packaging_ok: bool
    packaging_errors: list[dict[str, str]]
    header_inventory: list[dict[str, Any]]
    findings: list[Finding]
    verdict: str
    reusable_finding_ids: list[str]
    manual_finding_ids: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "spec": self.spec,
            "source_file": self.source_file,
            "source_text": self.source_text,
            "sha256": self.sha256,
            "metadata_version": self.metadata_version,
            "metadata_version_valid": self.metadata_version_valid,
            "packaging_ok": self.packaging_ok,
            "packaging_errors": self.packaging_errors,
            "header_inventory": self.header_inventory,
            "findings": [f.to_dict() for f in self.findings],
            "verdict": self.verdict,
            "reusable_finding_ids": self.reusable_finding_ids,
            "manual_finding_ids": self.manual_finding_ids,
        }


@dataclasses.dataclass
class BatchReview:
    batch_id: str
    rule_set_id: str
    ticket: dict[str, Any]
    ticket_normalized_expression: str
    review_order: list[str]
    artifacts: dict[str, ArtifactReview]

    def to_dict(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "rule_set_id": self.rule_set_id,
            "ticket": self.ticket,
            "ticket_normalized_expression": self.ticket_normalized_expression,
            "review_order": self.review_order,
            "artifacts": {
                artifact_id: artifact.to_dict()
                for artifact_id, artifact in self.artifacts.items()
            },
        }


def load_ticket(path: str | Path) -> dict[str, Any]:
    ticket_path = Path(path)
    try:
        ticket = json.loads(ticket_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReviewError(f"cannot read approval ticket {ticket_path}: {exc}") from exc
    if not isinstance(ticket, dict) or not ticket.get("approved_license_expression"):
        raise ReviewError(
            f"approval ticket {ticket_path} must contain "
            "'approved_license_expression'"
        )
    # The ticket only carries the normalized expression; validate it through the
    # same packaging normalizer so comparison is normalized-to-normalized.
    try:
        canonicalize_license_expression(str(ticket["approved_license_expression"]))
    except InvalidLicenseExpression as exc:
        raise ReviewError(
            f"approval ticket expression "
            f"{ticket['approved_license_expression']!r} is not a valid SPDX "
            f"expression under packaging: {exc}"
        ) from exc
    ticket["_path"] = str(ticket_path.resolve())
    return ticket


def load_manifest(path: str | Path) -> dict[str, Any]:
    manifest_path = Path(path)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReviewError(f"cannot read batch manifest {manifest_path}: {exc}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("artifacts"), list):
        raise ReviewError(
            f"batch manifest {manifest_path} must contain an 'artifacts' list"
        )
    if not manifest["artifacts"]:
        raise ReviewError(f"batch manifest {manifest_path} has no artifacts")
    for index, artifact in enumerate(manifest["artifacts"]):
        if not artifact.get("id") or not artifact.get("path"):
            raise ReviewError(
                f"artifact #{index} in {manifest_path} needs 'id' and 'path'"
            )
    manifest["_path"] = str(manifest_path.resolve())
    manifest["_base_dir"] = str(manifest_path.resolve().parent)
    return manifest


def _version_tuple(value: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in value.split("."):
        digits = "".join(char for char in chunk if char.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def _flatten_exception_group(exc: BaseException) -> list[BaseException]:
    sub_exceptions = getattr(exc, "exceptions", None)
    if sub_exceptions is None:
        return [exc]
    flattened: list[BaseException] = []
    for sub in sub_exceptions:
        flattened.extend(_flatten_exception_group(sub))
    return flattened


def collect_packaging_validation(text: str) -> tuple[bool, list[dict[str, str]]]:
    """Run packaging's structured ``Metadata.from_email`` validation.

    Returns ``(ok, errors)`` where each error is ``{"field", "message", "type"}``
    flattened out of any :class:`ExceptionGroup` packaging raised.
    """
    try:
        Metadata.from_email(text, validate=True)
    except Exception as exc:  # packaging wraps all validation failures in groups
        errors: list[dict[str, str]] = []
        for sub in _flatten_exception_group(exc):
            field = getattr(sub, "field", None) or ""
            errors.append(
                {
                    "field": str(field),
                    "message": str(sub),
                    "type": type(sub).__name__,
                }
            )
        return False, errors
    return True, []


def _make_evidence(
    spec: dict[str, Any],
    source_label: str,
    occurrence: HeaderOccurrence | None,
    *,
    routing: str | None,
    raw_value: str | None,
) -> Evidence:
    return Evidence(
        source_file=source_label,
        artifact_id=str(spec["id"]),
        artifact_kind=spec.get("kind"),
        archive=spec.get("archive"),
        metadata_member=spec.get("metadata_member"),
        commit=spec.get("commit"),
        header_name=occurrence.name if occurrence is not None else None,
        header_original_name=occurrence.original_name if occurrence is not None else None,
        header_ordinal=occurrence.ordinal if occurrence is not None else None,
        line_start=occurrence.line_start if occurrence is not None else None,
        line_end=occurrence.line_end if occurrence is not None else None,
        raw_header_block=occurrence.raw_block if occurrence is not None else None,
        raw_value=raw_value,
        routing=routing,
    )


def _occurrence_for(
    occurrences: list[HeaderOccurrence], name: str, ordinal: int
) -> HeaderOccurrence | None:
    for occurrence in occurrences:
        if occurrence.name == name and occurrence.ordinal == ordinal:
            return occurrence
    return None


def _build_header_inventory(
    occurrences: list[HeaderOccurrence],
    raw: dict[str, Any],
    unparsed: dict[str, list[str]],
) -> list[dict[str, Any]]:
    inventory: list[dict[str, Any]] = []
    for occurrence in occurrences:
        name = occurrence.name
        routing: str
        raw_field: str | None = None
        parser_value: str | None = None

        if name in unparsed:
            routing = f"unparsed:{name}"
            values = unparsed[name]
            if occurrence.ordinal - 1 < len(values):
                parser_value = values[occurrence.ordinal - 1]
        else:
            mapped_field = _EMAIL_TO_RAW_MAPPING.get(name)
            if mapped_field is None:
                routing = f"unmapped:{name}"
            else:
                routing = f"raw:{mapped_field}"
                raw_field = mapped_field
                value = raw.get(mapped_field)
                if isinstance(value, list):
                    if occurrence.ordinal - 1 < len(value):
                        parser_value = value[occurrence.ordinal - 1]
                elif occurrence.ordinal == 1:
                    parser_value = value if isinstance(value, str) else None

        inventory.append(
            {
                "header_name": name,
                "original_name": occurrence.original_name,
                "ordinal": occurrence.ordinal,
                "line_start": occurrence.line_start,
                "line_end": occurrence.line_end,
                "raw_header_block": occurrence.raw_block,
                "parser_value": parser_value,
                "routing": routing,
                "raw_field": raw_field,
            }
        )
    return inventory


def review_metadata_text(
    text: str,
    *,
    spec: dict[str, Any],
    source_label: str,
    ticket: dict[str, Any],
) -> ArtifactReview:
    """Review one metadata document supplied as text.

    *spec* must contain at least ``id``; provenance keys (``kind``, ``archive``,
    ``metadata_member``, ``commit``) are copied into every evidence record.
    *source_label* is the precise back-reference (absolute file path or
    ``archive!member``); prose uses a project-relative display form.
    """
    prose_label = _display_label(source_label)
    raw_bytes = text.encode("utf-8", errors="surrogateescape")
    sha256_digest = hashlib.sha256(raw_bytes).hexdigest()

    # Step 1: packaging's existing raw email-header parse.
    raw, unparsed = parse_email(text)

    # Step 2: packaging's structured validation under the declared metadata version.
    packaging_ok, packaging_errors = collect_packaging_validation(text)

    occurrences = index_headers(text)
    inventory = _build_header_inventory(occurrences, raw, unparsed)

    metadata_version = raw.get("metadata_version")
    metadata_version_value = (
        metadata_version if isinstance(metadata_version, str) else None
    )
    metadata_version_valid = (
        metadata_version_value is not None
        and (not _VALID_METADATA_VERSIONS or metadata_version_value in _VALID_METADATA_VERSIONS)
    )

    try:
        ticket_normalized = canonicalize_license_expression(
            str(ticket["approved_license_expression"])
        )
    except InvalidLicenseExpression as exc:  # pragma: no cover - guarded by load_ticket
        raise ReviewError(f"invalid ticket expression: {exc}") from exc
    ticket_recorded = str(ticket["approved_license_expression"])

    findings: list[Finding] = []
    sequence = 0

    def next_id() -> str:
        nonlocal sequence
        sequence += 1
        return f"{spec['id']}:F{sequence:02d}"

    def errors_for_header(header_name: str) -> list[dict[str, str]]:
        return [
            error
            for error in packaging_errors
            if error["field"] == header_name
            or error["field"] == _EMAIL_TO_RAW_MAPPING.get(header_name, "")
        ]

    # Walk physical header order so finding ids and report order follow the raw
    # document; each conclusion carries its own back-reference.
    for occurrence in occurrences:
        name = occurrence.name

        # --- Structured License-Expression routed into RawMetadata -----------
        if name == "license-expression" and name not in unparsed:
            raw_value = raw.get("license_expression")
            if not isinstance(raw_value, str) or occurrence.ordinal != 1:
                # Repeated expression headers would have been routed to unparsed;
                # guard anyway so a malformed routing never becomes evidence.
                continue
            evidence = _make_evidence(
                spec, source_label, occurrence, routing="raw:license_expression",
                raw_value=raw_value,
            )
            field_errors = errors_for_header("license-expression")

            normalized: str | None = None
            expression_error: str | None = None
            try:
                normalized = canonicalize_license_expression(raw_value)
            except InvalidLicenseExpression as exc:
                expression_error = str(exc)

            gate_ok = (
                metadata_version_valid
                and _version_tuple(metadata_version_value or "0")
                >= _version_tuple(LICENSE_EXPRESSION_ADDED)
            )

            if expression_error is not None:
                decision, reason = DECISION_MANUAL, REASON_EXPRESSION_UNPARSEABLE
                summary = (
                    f"License-Expression 原始值 {raw_value!r} 无法通过 packaging 的 "
                    f"SPDX 结构化校验：{expression_error}；不能作为规则证据，需人工核对。"
                )
                rule_basis = (
                    "内部规则要求 License-Expression 必须通过 "
                    "packaging.licenses.canonicalize_license_expression 校验。"
                )
            elif not gate_ok:
                decision, reason = DECISION_MANUAL, REASON_VERSION_GATE
                summary = (
                    f"License-Expression 仅在 Core Metadata {LICENSE_EXPRESSION_ADDED} "
                    f"及以上引入；本件声明版本为 {metadata_version_value!r}，"
                    "packaging 的版本门控不认可该结构化声明，需升级元数据版本或人工核对。"
                )
                rule_basis = (
                    "内部规则只认可在制品自身 Metadata-Version 下由 packaging "
                    "结构化校验通过的 License-Expression（字段 added="
                    f"{LICENSE_EXPRESSION_ADDED}）。"
                )
            elif field_errors:
                decision, reason = DECISION_MANUAL, REASON_PACKAGING_FIELD_ERROR
                detail = "; ".join(error["message"] for error in field_errors)
                summary = (
                    f"License-Expression 未通过 packaging 结构化校验：{detail}；"
                    "需人工核对。"
                )
                rule_basis = (
                    "packaging.metadata.Metadata.from_email(validate=True) 对该字段"
                    "报告了校验错误，结构化声明不予采信。"
                )
            elif normalized == ticket_normalized:
                decision, reason = DECISION_REUSE, REASON_STRUCTURED_MATCH
                summary = (
                    f"结构化 License-Expression {raw_value!r} 规范化为 {normalized!r}，"
                    f"在 Metadata-Version {metadata_version_value} 下通过 packaging "
                    f"校验，且与原审批单 {ticket.get('ticket_id', '?')} 记录的规范化"
                    f"表达式 {ticket_normalized!r} 一致：本声明项可复用原审批。"
                )
                rule_basis = (
                    "在对应元数据版本下验证通过的结构化声明，且规范化结果等于审批单"
                    "记录的规范化表达式，方可自动复用原审批。"
                )
            else:
                decision, reason = DECISION_NEW_APPROVAL, REASON_STRUCTURED_OUTSIDE_TICKET
                summary = (
                    f"结构化 License-Expression 规范化为 {normalized!r}，虽在 "
                    f"Metadata-Version {metadata_version_value} 下合法，但与原审批单"
                    f"记录的 {ticket_normalized!r} 不一致，超出原审批范围，需新审批/"
                    "人工确认。"
                )
                rule_basis = (
                    "结构化合法性不等于审批覆盖；规范化表达式与原审批记录不同时不得"
                    "复用原审批。"
                )

            findings.append(
                Finding(
                    finding_id=next_id(),
                    declaration_kind="license_expression_structured",
                    decision=decision,
                    reason_code=reason,
                    summary=summary,
                    rule_basis=rule_basis,
                    raw_value=raw_value,
                    normalized_expression=normalized,
                    metadata_version=metadata_version_value,
                    required_metadata_version=LICENSE_EXPRESSION_ADDED,
                    packaging_errors=field_errors,
                    evidence=evidence,
                )
            )
            continue

        # --- Legacy free-text License routed into RawMetadata ----------------
        if name == "license" and name not in unparsed:
            raw_value = raw.get("license")
            if not isinstance(raw_value, str) or occurrence.ordinal != 1:
                continue
            evidence = _make_evidence(
                spec, source_label, occurrence, routing="raw:license",
                raw_value=raw_value,
            )

            hint_normalized: str | None = None
            try:
                hint_normalized = canonicalize_license_expression(raw_value)
            except InvalidLicenseExpression:
                hint_normalized = None
            literal_match = raw_value.strip() == ticket_recorded.strip()
            canonical_match = hint_normalized is not None and hint_normalized == ticket_normalized

            comparison_note = (
                "原始值与审批记录字面相同" if literal_match else "原始值与审批记录字面不同"
            )
            if canonical_match:
                comparison_note += (
                    f"；其文本可被 packaging 规范化为 {hint_normalized!r}，恰好等于"
                    "审批单表达式，但这只是“看起来相同”，不改变证据渠道"
                )

            findings.append(
                Finding(
                    finding_id=next_id(),
                    declaration_kind="license_free_text",
                    decision=DECISION_MANUAL,
                    reason_code=REASON_FREE_TEXT_LICENSE,
                    summary=(
                        f"旧格式自由文本 License 头（{comparison_note}）。License 是"
                        "自由文本字段，packaging 不对其做 SPDX 结构化校验；按内部规则"
                        "不能仅凭值相同复用原审批，必须逐件人工确认。"
                    ),
                    rule_basis=(
                        "自由文本 License 不属于 Core Metadata 2.4 的 "
                        "License-Expression 结构化声明；旧值与当前结构化值不自动混用。"
                    ),
                    raw_value=raw_value,
                    normalized_expression=hint_normalized,
                    metadata_version=metadata_version_value,
                    required_metadata_version=None,
                    packaging_errors=errors_for_header("license"),
                    evidence=evidence,
                    upgrade_hint={
                        "target_header": (
                            f"License-Expression: {hint_normalized}"
                            if hint_normalized is not None
                            else "License-Expression: <由法务确认的合法 SPDX 表达式>"
                        ),
                        "target_metadata_version": "2.4",
                        "note": (
                            "迁移路径：在构建元数据中改用 License-Expression 并将 "
                            "Metadata-Version 提升到 2.4（或由支持 PEP 639 的构建后端"
                            "生成）；升级后重跑本审查，工具不会代为改写或放行。"
                        ),
                    },
                )
            )
            continue

        # --- Anything packaging put into unparsed (repeats/unknown/encoding) -
        if name in unparsed:
            values = list(unparsed[name])
            raw_value = values[occurrence.ordinal - 1] if occurrence.ordinal - 1 < len(values) else None
            evidence = _make_evidence(
                spec, source_label, occurrence, routing=f"unparsed:{name}",
                raw_value=raw_value,
            )
            field_errors = errors_for_header(name)
            mapped_field = _EMAIL_TO_RAW_MAPPING.get(name)

            if mapped_field is not None and len(values) > 1:
                reason = REASON_DUPLICATE_HEADER
                summary = (
                    f"单值字段 {name!r} 重复出现 {len(values)} 次（原值序列："
                    f"{values!r}）；packaging 不替调用方择一，整组进入 unparsed。"
                    f"本件是第 {occurrence.ordinal} 个原头（{raw_value!r}，"
                    f"位于 {prose_label}:{occurrence.line_start}），必须逐件人工核对"
                    "以判定有效声明与歧义处理。"
                )
                rule_basis = (
                    "预期只出现一次的头被重复时，packaging 把所有原值保留在 "
                    "unparsed；内部规则要求每个原头逐件确认，禁止工具静默取首/取末。"
                )
            elif mapped_field is not None:
                reason = REASON_UNPARSED_HEADER
                summary = (
                    f"已识别字段 {name!r} 的原头未被 packaging 解析为结构化值"
                    f"（原值 {raw_value!r}），需逐件人工核对。"
                )
                rule_basis = "packaging parse_email 将无法按字段类型处理的头放入 unparsed。"
            else:
                reason = REASON_UNRECOGNIZED_HEADER
                summary = (
                    f"未知/不受支持的头 {name!r}（原值 {raw_value!r}）被 packaging "
                    "归入 unparsed，需逐件人工确认其是否承载许可证声明。"
                )
                rule_basis = "未在 Core Metadata 映射中的头不会成为结构化规则证据。"

            findings.append(
                Finding(
                    finding_id=next_id(),
                    declaration_kind="unparsed_raw_header",
                    decision=DECISION_MANUAL,
                    reason_code=reason,
                    summary=summary,
                    rule_basis=rule_basis,
                    raw_value=raw_value,
                    normalized_expression=None,
                    metadata_version=metadata_version_value,
                    required_metadata_version=None,
                    packaging_errors=field_errors,
                    evidence=evidence,
                    related_values=values,
                )
            )
            continue

    # --- Packaging validation errors not tied to a walked header finding ------
    covered_error_fields = {
        error["field"]
        for finding in findings
        for error in finding.packaging_errors
        if error["field"]
    }
    for error in packaging_errors:
        field = error["field"]
        if field and field in covered_error_fields:
            continue
        occurrence = _occurrence_for(occurrences, field.lower(), 1) if field else None
        evidence = _make_evidence(
            spec, source_label, occurrence,
            routing=f"packaging-error:{field or 'metadata'}",
            raw_value=occurrence.raw_line if occurrence is not None else None,
        )
        findings.append(
            Finding(
                finding_id=next_id(),
                declaration_kind="packaging_validation_error",
                decision=DECISION_MANUAL,
                reason_code=REASON_PACKAGING_ERROR,
                summary=f"packaging 结构化校验错误（字段 {field or '?'}）：{error['message']}",
                rule_basis="Metadata.from_email(validate=True) 报告的校验错误必须人工处理。",
                raw_value=None,
                normalized_expression=None,
                metadata_version=metadata_version_value,
                required_metadata_version=None,
                packaging_errors=[error],
                evidence=evidence,
            )
        )

    reusable_ids = [f.finding_id for f in findings if f.decision == DECISION_REUSE]
    manual_ids = [f.finding_id for f in findings if f.decision != DECISION_REUSE]

    if not findings:
        verdict = VERDICT_NO_LICENSE_CLAIM
    elif manual_ids:
        verdict = VERDICT_MANUAL_REVIEW
    else:
        verdict = VERDICT_REUSE_APPROVED

    return ArtifactReview(
        artifact_id=str(spec["id"]),
        spec=dict(spec),
        source_file=source_label,
        source_text=text,
        sha256=sha256_digest,
        metadata_version=metadata_version_value,
        metadata_version_valid=metadata_version_valid,
        packaging_ok=packaging_ok,
        packaging_errors=packaging_errors,
        header_inventory=inventory,
        findings=findings,
        verdict=verdict,
        reusable_finding_ids=reusable_ids,
        manual_finding_ids=manual_ids,
    )


def review_artifact(
    spec: dict[str, Any],
    ticket: dict[str, Any],
    *,
    base_dir: str | Path | None = None,
) -> ArtifactReview:
    """Load one artifact's metadata (loose file or wheel/sdist archive) and review it."""
    source = load_artifact_source(spec, base_dir=base_dir)
    return review_metadata_text(
        source.text, spec=spec, source_label=source.label, ticket=ticket
    )


def review_batch(
    manifest: dict[str, Any],
    ticket: dict[str, Any],
) -> BatchReview:
    """Review every artifact in *manifest* preserving the manifest order."""
    base_dir = manifest.get("_base_dir")
    artifact_specs = manifest["artifacts"]
    ids = [str(artifact["id"]) for artifact in artifact_specs]
    if len(set(ids)) != len(ids):
        raise ReviewError(f"batch manifest {manifest.get('_path', '<memory>')} has duplicate artifact ids")

    reviews: dict[str, ArtifactReview] = {}
    for spec in artifact_specs:
        review = review_artifact(spec, ticket, base_dir=base_dir)
        reviews[review.artifact_id] = review

    try:
        ticket_normalized = canonicalize_license_expression(
            str(ticket["approved_license_expression"])
        )
    except InvalidLicenseExpression as exc:  # pragma: no cover - guarded by load_ticket
        raise ReviewError(f"invalid ticket expression: {exc}") from exc

    return BatchReview(
        batch_id=str(manifest.get("batch_id", "unnamed-batch")),
        rule_set_id=RULE_SET_ID,
        ticket={key: value for key, value in ticket.items() if not key.startswith("_")},
        ticket_normalized_expression=ticket_normalized,
        review_order=ids,
        artifacts=reviews,
    )
