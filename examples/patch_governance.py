"""Offline governance example for name-only scan and procurement history.

Run with ``python examples/patch_governance.py``. It prints Markdown tables
that can be recomputed from the same observations, evidence and approvals.

packageurl-python supplies parsing, canonicalization and ecosystem validation;
no registry or review service is contacted.
"""

from __future__ import annotations

from dataclasses import dataclass
from dataclasses import field
from enum import Enum
from typing import Iterable

from packageurl import PackageURL
from packageurl import ValidationSeverity


class EvidenceKind(str, Enum):
    SOURCE = "source"
    COMPLETION = "completion"


class GateState(str, Enum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    MISMATCH = "mismatch"


@dataclass(frozen=True)
class Observation:
    """One immutable scan or procurement arrival."""

    seq: int
    batch: int
    source: str
    name: str
    ecosystem: str | None = None
    version: str | None = None
    repository_url: str | None = None
    raw_ref: str = ""


@dataclass
class Evidence:
    ref: str
    kind: EvidenceKind
    purl: str
    issuer: str
    issued_at: str
    detail: dict[str, str] = field(default_factory=dict)
    active: bool = True


@dataclass
class Approval:
    ref: str
    purl: str
    source_ref: str
    review_ref: str
    revoked_reason: str | None = None


@dataclass(frozen=True)
class Install:
    ref: str
    purl: str


@dataclass(frozen=True)
class Decision:
    install_ref: str
    purl: str
    state: GateState
    reason: str
    approval_ref: str | None = None


def _has_error(messages: Iterable) -> bool:
    return any(message.severity == ValidationSeverity.ERROR for message in messages)


def _coordinate(purl: PackageURL) -> str:
    return PackageURL(
        type=purl.type,
        namespace=purl.namespace,
        name=purl.name,
        version=purl.version,
    ).to_string()


class Governance:
    def __init__(self) -> None:
        self.observations: list[Observation] = []
        self.evidence: dict[str, Evidence] = {}
        self.approvals: dict[str, Approval] = {}

    def ingest(self, observation: Observation) -> None:
        if any(row.seq == observation.seq for row in self.observations):
            raise ValueError(f"duplicate observation sequence: {observation.seq}")
        self.observations.append(observation)

    def add_evidence(self, evidence: Evidence) -> None:
        if evidence.ref in self.evidence:
            raise ValueError(f"duplicate evidence: {evidence.ref}")
        self.evidence[evidence.ref] = evidence

    def add_approval(self, approval: Approval) -> None:
        if approval.ref in self.approvals:
            raise ValueError(f"duplicate approval: {approval.ref}")
        self.approvals[approval.ref] = approval

    def revoke_source(self, source_ref: str) -> list[Approval]:
        """Revoke one source credential; return approvals it invalidates."""
        evidence = self.evidence[source_ref]
        if evidence.kind != EvidenceKind.SOURCE:
            raise ValueError(f"not a source credential: {source_ref}")

        evidence.active = False
        revoked = []
        for approval in self.approvals.values():
            if approval.source_ref == source_ref and approval.revoked_reason is None:
                approval.revoked_reason = f"source credential revoked: {source_ref}"
                revoked.append(approval)
        return revoked

    def canonical(self, observation: Observation) -> PackageURL | None:
        """Return a canonical purl only when type, name and version exist and validate."""
        if not (observation.ecosystem and observation.name and observation.version):
            return None

        qualifiers = None
        if observation.repository_url:
            qualifiers = {"repository_url": observation.repository_url}

        try:
            purl = PackageURL(
                type=observation.ecosystem,
                name=observation.name,
                version=observation.version,
                qualifiers=qualifiers,
            )
        except ValueError:
            return None

        if _has_error(purl.validate(strict=True)):
            return None
        return purl

    def _canonical_rows(self) -> list[tuple[Observation, PackageURL]]:
        rows = []
        for observation in self.observations:
            purl = self.canonical(observation)
            if purl:
                rows.append((observation, purl))
        return rows

    def _active_evidence(self, kind: EvidenceKind, purl: str) -> list[Evidence]:
        return [
            item
            for item in self.evidence.values()
            if item.kind == kind and item.purl == purl and item.active
        ]

    def _approval_active(self, approval: Approval) -> bool:
        source = self.evidence.get(approval.source_ref)
        review = self.evidence.get(approval.review_ref)
        return bool(
            approval.revoked_reason is None
            and source
            and source.active
            and review
            and review.active
        )

    def stats(self) -> dict[str, object]:
        rows = self._canonical_rows()
        assets = {_coordinate(purl) for _, purl in rows}
        source_missing = [
            observation
            for observation, purl in rows
            if not self._active_evidence(EvidenceKind.SOURCE, purl.to_string())
        ]
        ecosystems_by_name: dict[str, set[str]] = {}
        for observation in self.observations:
            if observation.ecosystem:
                ecosystems_by_name.setdefault(observation.name, set()).add(observation.ecosystem)

        return {
            "raw_observations": len(self.observations),
            "name_only_rows": sum(1 for row in self.observations if not row.version),
            "invalid_rows": sum(
                1 for row in self.observations if row.version and not self.canonical(row)
            ),
            "asset_coordinates": sorted(assets),
            "asset_occurrences": len(rows),
            "source_missing_occurrences": len(source_missing),
            "name_collisions": {
                name: sorted(kinds) for name, kinds in ecosystems_by_name.items() if len(kinds) > 1
            },
            "active_approvals": sorted(
                approval.ref
                for approval in self.approvals.values()
                if self._approval_active(approval)
            ),
            "revoked_approvals": sorted(
                approval.ref
                for approval in self.approvals.values()
                if approval.revoked_reason is not None
            ),
        }

    def classify(self, observation: Observation) -> str:
        purl = self.canonical(observation)
        if not purl:
            return "name-only" if not observation.version else "invalid"
        source = self._active_evidence(EvidenceKind.SOURCE, purl.to_string())
        review = self._active_evidence(EvidenceKind.COMPLETION, purl.to_string())
        if source and review:
            return "asset + source + reviewed"
        return "asset + source" if source else "asset + source missing"

    def _has_other_repository(self, purl: PackageURL, coordinate: str) -> bool:
        """Flag a repository URL that conflicts with reconciled observations."""
        target = purl.qualifiers.get("repository_url")
        if not target:
            return False
        repositories = {
            row.qualifiers.get("repository_url")
            for _, row in self._canonical_rows()
            if _coordinate(row) == coordinate and row.qualifiers.get("repository_url")
        }
        return bool(repositories) and target not in repositories

    def decide(self, install: Install) -> Decision:
        """Fail closed unless the exact install purl is covered by active evidence."""
        try:
            purl = PackageURL.from_string(install.purl)
        except ValueError as error:
            return Decision(install.ref, install.purl, GateState.MISMATCH, f"invalid purl: {error}")

        if _has_error(purl.validate(strict=True)):
            return Decision(install.ref, install.purl, GateState.MISMATCH, "invalid purl")

        purl_str = purl.to_string()
        coordinate = _coordinate(purl)
        rows = self._canonical_rows()
        same_coordinate = [
            (observation, row) for observation, row in rows if _coordinate(row) == coordinate
        ]

        if not same_coordinate:
            other_type = [
                observation
                for observation, row in rows
                if row.type != purl.type and row.name == purl.name and row.version == purl.version
            ]
            reason = "no reconciled observation"
            if other_type:
                reason += f"; same name and version only under {other_type[0].ecosystem!r}"
            return Decision(install.ref, purl_str, GateState.UNVERIFIED, reason)

        if self._has_other_repository(purl, coordinate):
            return Decision(
                install.ref,
                purl_str,
                GateState.MISMATCH,
                "repository source differs from reconciled observation",
            )

        approvals = [approval for approval in self.approvals.values() if approval.purl == purl_str]
        active_approvals = [approval for approval in approvals if self._approval_active(approval)]
        if active_approvals:
            return Decision(
                install.ref,
                purl_str,
                GateState.VERIFIED,
                "exact purl, source and completion receipt agree",
                active_approvals[0].ref,
            )
        if approvals:
            return Decision(
                install.ref,
                purl_str,
                GateState.UNVERIFIED,
                f"approval retracted: {approvals[0].ref}",
            )

        source = self._active_evidence(EvidenceKind.SOURCE, purl_str)
        review = self._active_evidence(EvidenceKind.COMPLETION, purl_str)
        if not source:
            reason = "source credential missing"
        elif not review:
            reason = "completion receipt missing"
        else:
            reason = "approval binding missing"
        return Decision(install.ref, purl_str, GateState.UNVERIFIED, reason)


def markdown_table(headers: list[str], rows: list[list[str]]) -> str:
    def cell(value: object) -> str:
        return str(value).replace("|", "\\|")

    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join(["---"] * len(headers)) + "|",
    ]
    lines.extend("| " + " | ".join(cell(value) for value in row) + " |" for row in rows)
    return "\n".join(lines)


def build_example() -> Governance:
    governance = Governance()
    for observation in [
        Observation(1, 1, "procurement-report", "alpha-sdk", raw_ref="batch1:proc-001"),
        Observation(2, 1, "scan", "alpha-sdk", ecosystem="npm", raw_ref="batch1:scan-002"),
        Observation(
            3,
            2,
            "scan",
            "alpha-sdk",
            ecosystem="pypi",
            version="2.1.0",
            repository_url="https://pypi.org/simple",
            raw_ref="batch2:scan-003",
        ),
        Observation(
            4,
            2,
            "scan",
            "alpha-sdk",
            ecosystem="npm",
            version="4.0.0",
            repository_url="https://registry.npmjs.org",
            raw_ref="batch2:scan-004",
        ),
        Observation(
            5,
            2,
            "scan",
            "alpha-sdk",
            ecosystem="pypi",
            version="2.1.0",
            raw_ref="batch2:scan-005",
        ),
    ]:
        governance.ingest(observation)

    pypi = "pkg:pypi/alpha-sdk@2.1.0?repository_url=https://pypi.org/simple"
    npm = "pkg:npm/alpha-sdk@4.0.0?repository_url=https://registry.npmjs.org"

    governance.add_evidence(
        Evidence(
            "cred:pypi:scan-1128",
            EvidenceKind.SOURCE,
            pypi,
            "scanner-a",
            "2026-11-28T09:00:00Z",
            {"repository_url": "https://pypi.org/simple", "sha256": "111111"},
        )
    )
    governance.add_evidence(
        Evidence(
            "review:pypi:PA-101",
            EvidenceKind.COMPLETION,
            pypi,
            "security-team",
            "2026-11-29T10:00:00Z",
            {"patch_review": "PA-101", "result": "reviewed"},
        )
    )
    governance.add_evidence(
        Evidence(
            "cred:npm:scan-1128",
            EvidenceKind.SOURCE,
            npm,
            "scanner-a",
            "2026-11-28T09:05:00Z",
            {"repository_url": "https://registry.npmjs.org", "sha256": "222222"},
        )
    )
    governance.add_evidence(
        Evidence(
            "review:npm:PA-202",
            EvidenceKind.COMPLETION,
            npm,
            "security-team",
            "2026-11-29T10:05:00Z",
            {"patch_review": "PA-202", "result": "reviewed"},
        )
    )
    governance.add_approval(Approval("PA-101", pypi, "cred:pypi:scan-1128", "review:pypi:PA-101"))
    governance.add_approval(Approval("PA-202", npm, "cred:npm:scan-1128", "review:npm:PA-202"))
    return governance


def main() -> None:
    governance = build_example()

    rows = []
    for observation in governance.observations:
        purl = governance.canonical(observation)
        rows.append(
            [
                observation.seq,
                observation.batch,
                f"{observation.ecosystem or '?'}:{observation.name}"
                + (f"@{observation.version}" if observation.version else ""),
                purl.to_string() if purl else "—",
                _coordinate(purl) if purl else "—",
                governance.classify(observation),
            ]
        )
    print("## Observations and history decisions")
    print(
        markdown_table(["seq", "batch", "input", "canonical purl", "asset key", "decision"], rows)
    )

    stats = governance.stats()
    print("\n## Statistics")
    print(
        markdown_table(
            ["metric", "value"],
            [
                ["raw observations", stats["raw_observations"]],
                ["name-only rows retained", stats["name_only_rows"]],
                ["invalid rows retained", stats["invalid_rows"]],
                ["canonical asset coordinates", len(stats["asset_coordinates"])],
                ["asset occurrences", stats["asset_occurrences"]],
                ["source-missing occurrences", stats["source_missing_occurrences"]],
                ["name collisions", stats["name_collisions"]],
                ["active approvals", stats["active_approvals"]],
            ],
        )
    )
    print("\nAsset coordinates:")
    for key in stats["asset_coordinates"]:
        print(f"- `{key}`")

    installs = [
        Install("I-1", "pkg:pypi/alpha-sdk@2.1.0?repository_url=https://pypi.org/simple"),
        Install("I-2", "pkg:npm/alpha-sdk@4.0.0?repository_url=https://registry.npmjs.org"),
        Install("I-3", "pkg:pypi/alpha-sdk@2.1.0"),
        Install("I-4", "pkg:pypi/alpha-sdk@2.1.0?repository_url=https://mirror.example/pypi"),
        Install("I-5", "pkg:npm/alpha-sdk@2.1.0?repository_url=https://registry.npmjs.org"),
    ]
    decisions = [governance.decide(install) for install in installs]
    print("\n## Release gate")
    print(
        markdown_table(
            ["install", "purl", "state", "reason", "bound approval"],
            [
                [
                    decision.install_ref,
                    decision.purl,
                    decision.state.value,
                    decision.reason,
                    decision.approval_ref or "—",
                ]
                for decision in decisions
            ],
        )
    )

    print("\n## Revoke source credential cred:pypi:scan-1128")
    revoked = governance.revoke_source("cred:pypi:scan-1128")
    print("Revoked approvals: " + ", ".join(approval.ref for approval in revoked))
    after = [governance.decide(install) for install in installs]
    print(
        markdown_table(
            ["install", "before", "after", "reason after", "bound approval after"],
            [
                [
                    before.install_ref,
                    before.state.value,
                    after_decision.state.value,
                    after_decision.reason,
                    after_decision.approval_ref or "—",
                ]
                for before, after_decision in zip(decisions, after)
            ],
        )
    )
    after_stats = governance.stats()
    print("\nAfter revocation:")
    print(
        markdown_table(
            ["metric", "value"],
            [
                ["raw observations", after_stats["raw_observations"]],
                ["canonical asset coordinates", len(after_stats["asset_coordinates"])],
                ["active approvals", after_stats["active_approvals"]],
                ["revoked approvals", after_stats["revoked_approvals"]],
            ],
        )
    )


if __name__ == "__main__":
    main()
