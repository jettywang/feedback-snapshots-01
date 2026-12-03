from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from anyio.lowlevel import RunVar

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

__all__ = [
    "ApprovalConfig",
    "ApprovalScope",
    "ApprovedPublication",
    "BASE_CONFIG",
    "EXTERNAL_SCOPE_V1",
    "EXTERNAL_SCOPE_V2",
    "INTERNAL_SCOPE",
    "NARROWED_EXTERNAL_SCOPE",
    "approval_scope_var",
    "approve_report",
    "resolve_request_scope",
]


@dataclass(frozen=True, slots=True)
class ApprovalScope:
    """An immutable approval range: the report fields a channel may publish.

    The scope is a set of field names.  Projection is the only way a report
    leaves the process, so a narrower scope cannot publish fields outside
    its set.
    """

    name: str
    fields: frozenset[str]

    def project(self, report: Mapping[str, Any]) -> dict[str, Any]:
        """Return a copy of ``report`` projected onto the approved fields.

        Keys are emitted in sorted order so the published field set is
        stable and easy to reconcile.
        """
        return {
            field_name: report[field_name]
            for field_name in sorted(self.fields)
            if field_name in report
        }

    def narrow(self, allowed_fields: Iterable[str]) -> ApprovalScope:
        """Derive a temporary scope whose fields are a subset of this one."""
        return ApprovalScope(
            name=f"{self.name}#narrow",
            fields=self.fields & frozenset(allowed_fields),
        )


#: Wide default for internal reports: operational detail stays inside.
INTERNAL_SCOPE = ApprovalScope(
    name="internal-base",
    fields=frozenset(
        {
            "report_id",
            "title",
            "summary",
            "body",
            "author",
            "internal_notes",
            "customer_email",
        }
    ),
)

#: External (outgoing) base configuration for the first observed loop.
EXTERNAL_SCOPE_V1 = ApprovalScope(
    name="external-base-v1",
    fields=frozenset({"report_id", "title", "summary", "author"}),
)

#: External base configuration for a later loop after the approval set grows.
EXTERNAL_SCOPE_V2 = ApprovalScope(
    name="external-base-v2",
    fields=frozenset({"report_id", "title", "summary", "author", "category"}),
)

#: The temporary narrowing used by the outgoing report's inner override.
NARROWED_EXTERNAL_SCOPE = EXTERNAL_SCOPE_V1.narrow({"report_id", "title"})


@dataclass(frozen=True, slots=True)
class ApprovalConfig:
    """Process-level base configuration for the reporting channels."""

    channel_defaults: Mapping[str, ApprovalScope]
    run_default: ApprovalScope


#: Base configuration shared by every loop of the long-lived process.
BASE_CONFIG = ApprovalConfig(
    channel_defaults={
        "internal": INTERNAL_SCOPE,
        "external": EXTERNAL_SCOPE_V1,
    },
    run_default=EXTERNAL_SCOPE_V1,
)

#: The one same-named RunVar reused across all AnyIO runs of the process.
#:
#: Its storage is keyed by the running event loop, so a second
#: ``anyio.run`` with this same instance starts from ``run_default``; values
#: set inside a finished loop never leak into the next one.  Inside a loop
#: every task shares the single slot, which is why per-request scope is
#: frozen into ``ApprovedPublication`` instead of being re-read at send time.
approval_scope_var: RunVar[ApprovalScope] = RunVar(
    name="report_approval_scope",
    default=BASE_CONFIG.run_default,
)


@dataclass(frozen=True, slots=True)
class ApprovedPublication:
    """A send-ready report result with the scope frozen at approval time.

    The later send task must use this record (and its projected payload)
    rather than reading ``approval_scope_var`` again: the RunVar may already
    have been restored by an override exit, a failed nested override, or
    another report's interleaved change.
    """

    job_id: str
    channel: str
    report_id: str
    scope_name: str
    frozen_fields: tuple[str, ...]
    payload: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        """Serialize the record for ledger output."""
        return {
            "job_id": self.job_id,
            "channel": self.channel,
            "report_id": self.report_id,
            "scope": self.scope_name,
            "fields": list(self.frozen_fields),
            "payload": self.payload,
        }


def resolve_request_scope(
    channel: str,
    *,
    request_override: ApprovalScope | None = None,
    loop_default: ApprovalScope | None = None,
    config: ApprovalConfig = BASE_CONFIG,
) -> ApprovalScope:
    """Resolve the scope a report request actually adopts.

    Precedence: an explicit per-request temporary override (the narrowing)
    wins; otherwise the loop-level outer scope read from the RunVar applies;
    otherwise the channel's configured base default is used.  Calls without
    any override therefore keep the original default for their channel.
    """
    if request_override is not None:
        return request_override
    if loop_default is not None:
        return loop_default
    return config.channel_defaults[channel]


def approve_report(
    report: Mapping[str, Any],
    *,
    job_id: str,
    channel: str,
    request_override: ApprovalScope | None = None,
    loop_default: ApprovalScope | None = None,
    config: ApprovalConfig = BASE_CONFIG,
) -> ApprovedPublication:
    """Resolve the request scope, project the report and freeze the result."""
    scope = resolve_request_scope(
        channel,
        request_override=request_override,
        loop_default=loop_default,
        config=config,
    )
    payload = scope.project(report)
    return ApprovedPublication(
        job_id=job_id,
        channel=channel,
        report_id=str(report.get("report_id", job_id)),
        scope_name=scope.name,
        frozen_fields=tuple(payload.keys()),
        payload=dict(payload),
    )
