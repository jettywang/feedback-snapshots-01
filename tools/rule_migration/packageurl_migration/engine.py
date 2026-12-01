# Copyright (c) the purl authors
# SPDX-License-Identifier: MIT

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from packageurl import PackageURL

from .models import (
    INCOMPARABLE_UNKNOWN_TYPE,
    INCOMPARABLE_UNPARSEABLE,
    STATUS_CHANGED,
    STATUS_IMPROVED,
    STATUS_INCOMPARABLE,
    STATUS_REGRESSED,
    STATUS_UNCHANGED,
    TypeRule,
    sha256_of,
)

SEVERITY_RANK = {"info": 1, "warning": 2, "error": 3}

OUTCOME_VALID = "valid"
OUTCOME_WARNING = "warning"
OUTCOME_INVALID = "invalid"
OUTCOME_UNKNOWN_TYPE = "unknown-type"
OUTCOME_UNPARSEABLE = "unparseable"


@dataclass
class Finding:
    severity: str
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"severity": self.severity, "code": self.code, "message": self.message}


@dataclass
class ValidationOutcome:
    purl: str
    rule_type: Optional[str]
    rule_fingerprint: Optional[str]
    status: str
    findings: list[Finding] = field(default_factory=list)

    def signature(self) -> str:
        payload = [finding.to_dict() for finding in self.findings]
        return sha256_of(payload)

    def severity_rank(self) -> int:
        if not self.findings:
            return 0
        return max(SEVERITY_RANK[finding.severity] for finding in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "purl": self.purl,
            "rule_type": self.rule_type,
            "rule_fingerprint": self.rule_fingerprint,
            "status": self.status,
            "findings": [finding.to_dict() for finding in self.findings],
            "signature": self.signature(),
        }


def _derive_status(findings: list[Finding]) -> str:
    if any(finding.severity == "error" for finding in findings):
        return OUTCOME_INVALID
    if findings:
        return OUTCOME_WARNING
    return OUTCOME_VALID


def validate_purl(purl_string: str, rules: dict[str, TypeRule], strict: bool = False):
    """Validate one purl string against a rule generation, fully offline."""
    try:
        purl = PackageURL.from_string(purl_string, normalize_purl=False)
    except Exception as exc:
        finding = Finding(
            severity="error",
            code="parse-error",
            message=f"Invalid purl {purl_string!r} string: {exc}",
        )
        return ValidationOutcome(
            purl=purl_string,
            rule_type=None,
            rule_fingerprint=None,
            status=OUTCOME_UNPARSEABLE,
            findings=[finding],
        )

    rule = rules.get(purl.type)
    if rule is None:
        finding = Finding(
            severity="error",
            code="unknown-type",
            message=f"No validation rule available for purl type: {purl.type!r}",
        )
        return ValidationOutcome(
            purl=purl_string,
            rule_type=purl.type,
            rule_fingerprint=None,
            status=OUTCOME_UNKNOWN_TYPE,
            findings=[finding],
        )

    findings: list[Finding] = []

    if rule.namespace_requirement == "prohibited" and purl.namespace:
        findings.append(
            Finding(
                severity="error",
                code="namespace-prohibited",
                message=f"Namespace is prohibited for purl type: {rule.type!r}",
            )
        )
    elif rule.namespace_requirement == "required" and not purl.namespace:
        findings.append(
            Finding(
                severity="error",
                code="namespace-required",
                message=f"Namespace is required for purl type: {rule.type!r}",
            )
        )

    if (
        not rule.namespace_case_sensitive
        and purl.namespace
        and purl.namespace.lower() != purl.namespace
    ):
        findings.append(
            Finding(
                severity="warning",
                code="namespace-case",
                message=f"Namespace is not lowercased for purl type: {rule.type!r}",
            )
        )

    if not rule.name_case_sensitive and purl.name and purl.name.lower() != purl.name:
        findings.append(
            Finding(
                severity="warning",
                code="name-case",
                message=f"Name is not lowercased for purl type: {rule.type!r}",
            )
        )

    if not rule.version_case_sensitive and purl.version and purl.version.lower() != purl.version:
        findings.append(
            Finding(
                severity="warning",
                code="version-case",
                message=f"Version is not lowercased for purl type: {rule.type!r}",
            )
        )

    if rule.name_pattern and purl.name and not re.fullmatch(rule.name_pattern, purl.name):
        findings.append(
            Finding(
                severity="error",
                code="name-pattern",
                message=(
                    f"Name {purl.name!r} does not match required pattern "
                    f"{rule.name_pattern!r} for purl type: {rule.type!r}"
                ),
            )
        )

    if strict and purl.qualifiers:
        disallowed = sorted(set(purl.qualifiers) - set(rule.allowed_qualifiers))
        if disallowed:
            findings.append(
                Finding(
                    severity="info",
                    code="disallowed-qualifier",
                    message=(
                        f"Invalid qualifiers found: {', '.join(disallowed)}. "
                        f"Allowed qualifiers are: {', '.join(sorted(rule.allowed_qualifiers))}"
                    ),
                )
            )

    return ValidationOutcome(
        purl=purl_string,
        rule_type=rule.type,
        rule_fingerprint=rule.fingerprint(),
        status=_derive_status(findings),
        findings=findings,
    )


def compare_outcomes(old: ValidationOutcome, new: ValidationOutcome):
    """Classify how the outcome for one coordinate changed between generations."""
    if old.status == OUTCOME_UNPARSEABLE and new.status == OUTCOME_UNPARSEABLE:
        return STATUS_UNCHANGED, None
    if old.status == OUTCOME_UNPARSEABLE or new.status == OUTCOME_UNPARSEABLE:
        return STATUS_INCOMPARABLE, INCOMPARABLE_UNPARSEABLE
    if old.status == OUTCOME_UNKNOWN_TYPE or new.status == OUTCOME_UNKNOWN_TYPE:
        return STATUS_INCOMPARABLE, INCOMPARABLE_UNKNOWN_TYPE

    if old.signature() == new.signature():
        return STATUS_UNCHANGED, None

    old_rank = old.severity_rank()
    new_rank = new.severity_rank()
    if new_rank < old_rank:
        return STATUS_IMPROVED, None
    if new_rank > old_rank:
        return STATUS_REGRESSED, None
    return STATUS_CHANGED, None
