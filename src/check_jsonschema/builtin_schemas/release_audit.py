"""Top-level release audit for builtin schema material groups."""

from __future__ import annotations

import dataclasses
import importlib.resources
import pathlib
import typing as t

from . import read_builtin_schema_bytes
from .approval import (
    APPROVAL_PATH_BUILTIN,
    APPROVAL_PATH_LOCAL,
    ApprovalLedger,
    ReleaseDecision,
    collect_material_group,
    evaluate_group,
    file_root,
    local_decision,
    resource_root,
    sidecar_ledger,
)


def package_sidecar(package: str, short_name: str) -> str | None:
    for relative in (f"sha256/{short_name}.sha256", f"{short_name}.sha256"):
        try:
            candidate = importlib.resources.files(package).joinpath(relative)
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8").strip()
        except (FileNotFoundError, ModuleNotFoundError):
            continue
    return None


def file_sidecar(directory: pathlib.Path, short_name: str) -> str | None:
    for relative in (
        directory / f"{short_name}.sha256",
        directory / "sha256" / f"{short_name}.sha256",
    ):
        try:
            if relative.is_file():
                return relative.read_text(encoding="utf-8").strip()
        except OSError:
            continue
    return None


def audit_builtin_group(
    *,
    schema_name: str,
    ledger: ApprovalLedger | None = None,
) -> ReleaseDecision:
    """Audit a bundled schema and every companion resource it actually uses."""
    canonical, package, resource, content = read_builtin_schema_bytes(schema_name)
    short_name = resource[: -len(".json")] if resource.endswith(".json") else resource

    group = collect_material_group(
        group_name=canonical,
        approval_path=APPROVAL_PATH_BUILTIN,
        main_name=resource,
        main_content=content,
        main_origin=f"{package}/{resource}",
        root=resource_root(package),
        allow_basename_fallback=True,
    )

    if ledger is None:
        ledger = sidecar_ledger(
            group_name=canonical,
            material_names=[material.name for material in group.materials],
            read_sidecar=lambda name: package_sidecar(
                package, name[: -len(".json")] if name.endswith(".json") else name
            ),
        )
    return evaluate_group(group, ledger)


def audit_local_group(
    *,
    schema_path: pathlib.Path | str,
    group_name: str | None = None,
    ledger: ApprovalLedger | None = None,
) -> ReleaseDecision:
    """Audit an independently specified local schema on its own approval path."""
    path = pathlib.Path(schema_path)
    content = path.read_bytes()
    directory = path.parent
    canonical = group_name or path.name

    group = collect_material_group(
        group_name=canonical,
        approval_path=APPROVAL_PATH_LOCAL,
        main_name=path.name,
        main_content=content,
        main_origin=str(path),
        root=file_root(directory),
        allow_basename_fallback=True,
    )

    if ledger is None:
        ledger = sidecar_ledger(
            group_name=canonical,
            material_names=[material.name for material in group.materials],
            read_sidecar=lambda name: file_sidecar(
                directory,
                name[: -len(".json")] if name.endswith(".json") else name,
            ),
        )
    return local_decision(group, ledger)


@dataclasses.dataclass
class AuditReport:
    decisions: list[ReleaseDecision]

    @property
    def release_ready(self) -> bool:
        return all(decision.release_ready for decision in self.decisions)

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "release_ready": self.release_ready,
            "groups": [decision.to_dict() for decision in self.decisions],
        }


def audit_all_vendored(
    *,
    ledger: ApprovalLedger | None = None,
) -> AuditReport:
    """Audit every vendored builtin schema as its own material group.

    This is the broad "release check" entry point: each catalog schema is
    evaluated together with the companion resources it references.
    """
    from ..catalog import SCHEMA_CATALOG

    decisions: list[ReleaseDecision] = []
    for short_name in SCHEMA_CATALOG:
        name = f"vendor.{short_name}"
        if ledger is None:
            decisions.append(audit_builtin_group(schema_name=name))
        else:
            decisions.append(audit_builtin_group(schema_name=name, ledger=ledger))
    return AuditReport(decisions=decisions)
