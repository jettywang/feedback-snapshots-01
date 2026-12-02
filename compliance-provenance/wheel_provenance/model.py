"""Data model separating publisher claims from deployer declarations.

The compliance boundary is expressed as *claims*: every piece of metadata has
a purpose, an owner (origin), a scope of application and a source file.  The
backend never merges two claims into one field; overlapping claims are kept
side by side in the provenance manifest with an explicit resolution rule.
"""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import ProvenanceInputError

SCHEMA_MANIFEST = "wheel-deployment-provenance/1"
SCHEMA_DEPLOYMENT_METADATA = "deployment-metadata/1"

#: The bytes came from the wheel produced by the distribution publisher.
ORIGIN_PUBLISHER = "publisher-wheel"
#: The bytes/declaration were supplied by the caller (deployment program).
ORIGIN_DEPLOYER = "deployment-caller"
#: The installer backend generated the file (e.g. entry-point launcher).
ORIGIN_TOOL = "installer-generated"
#: The regenerated RECORD file itself.
ORIGIN_RECORD = "record-self"

PURPOSE_APPROVAL = "approval"
PURPOSE_SOURCE = "source"
PURPOSE_CLASSIFICATION = "classification"


@dataclass(frozen=True)
class Claim:
    """One declarative metadata item with explicit attribution and scope."""

    purpose: str
    identifier: str
    reference: str | None
    declared_by: str
    scope: str
    scope_target: str
    origin: str
    source_file: str
    statement: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "purpose": self.purpose,
            "identifier": self.identifier,
            "reference": self.reference,
            "declared_by": self.declared_by,
            "scope": self.scope,
            "scope_target": self.scope_target,
            "origin": self.origin,
            "source_file": self.source_file,
            "statement": self.statement,
        }


@dataclass
class PublisherSnapshot:
    """Everything the backend read out of the publisher's wheel."""

    wheel_path: Path
    wheel_filename: str
    wheel_sha256: str
    wheel_size: int
    distribution: str
    version: str
    dist_info_dir: str
    metadata_headers: dict[str, Any]
    wheel_headers: dict[str, str]
    record_rows: list[tuple[str, str, str]]
    dist_info_files: list[str]
    entry_points_text: str | None
    claims: list[Claim]


@dataclass
class DeploymentMetadata:
    """The one metadata item supplied by the calling deployment application.

    The approval fields are the "approval provenance" the reviewer must be able
    to trace: who approved this deployment, under which ticket/reference, and
    for which scope.
    """

    approval_id: str
    approver: str
    approval_reference: str
    purpose: str = PURPOSE_APPROVAL
    schema: str = SCHEMA_DEPLOYMENT_METADATA
    deployer_name: str = "deployment-app"
    approved_at: str | None = None
    operator: str | None = None
    environment: str | None = None
    scope: str = "deployment"
    scope_target: str | None = None
    received_from: str | None = None
    source_url: str | None = None
    requested: bool = True
    notes: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    metadata_file: str | None = None

    REQUIRED_APPROVAL_FIELDS: tuple[str, ...] = (
        "approval_id",
        "approver",
        "approval_reference",
    )

    @classmethod
    def from_dict(
        cls, data: dict[str, Any], *, metadata_file: str | None = None
    ) -> "DeploymentMetadata":
        if not isinstance(data, dict):
            raise ProvenanceInputError("caller metadata must be a JSON object")
        field_names = {f.name for f in dataclasses.fields(cls)} - {"extra"}
        known = {key: value for key, value in data.items() if key in field_names}
        extra = {key: value for key, value in data.items() if key not in field_names}
        obj = cls(extra=extra, metadata_file=metadata_file, **known)
        obj.validate()
        return obj

    @classmethod
    def from_json_file(cls, path: str | Path) -> "DeploymentMetadata":
        path_obj = Path(path)
        try:
            data = json.loads(path_obj.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ProvenanceInputError(
                f"cannot read caller metadata {path_obj}: {exc}"
            ) from exc
        return cls.from_dict(data, metadata_file=path_obj.name)

    def validate(self) -> None:
        if self.purpose == PURPOSE_APPROVAL:
            missing = [
                name
                for name in self.REQUIRED_APPROVAL_FIELDS
                if not str(getattr(self, name) or "").strip()
            ]
            if missing:
                raise ProvenanceInputError(
                    "caller approval metadata is missing required provenance "
                    f"fields: {', '.join(missing)}"
                )

    def to_claim(self, *, target_label: str | None = None) -> Claim:
        return Claim(
            purpose=self.purpose,
            identifier=self.approval_id,
            reference=self.approval_reference,
            declared_by=self.deployer_name,
            scope=self.scope,
            scope_target=(
                target_label
                or self.scope_target
                or self.environment
                or "deployment"
            ),
            origin=ORIGIN_DEPLOYER,
            source_file=self.metadata_file or "deployment-metadata.json",
            statement=self.notes,
            raw={
                "approver": self.approver,
                "operator": self.operator,
                "approved_at": self.approved_at,
                "environment": self.environment,
                "received_from": self.received_from,
            },
        )

    def to_dict(self) -> dict[str, Any]:
        result = {
            f.name: getattr(self, f.name)
            for f in dataclasses.fields(self)
            if f.name not in ("extra",)
        }
        result.update(self.extra)
        return result
