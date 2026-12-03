"""Backend connection approval driven by provenance-checked transport evidence."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from anyio.abc import SocketAttribute
from anyio.streams.tls import TLSAttribute

from transport_approval.names import attr_name
from transport_approval.provenance import (
    AttributeEvidence,
    collect_evidence,
    explain_evidence,
)

# Only these fields are ever emitted or considered. Everything else is dropped
# at the evidence-collection boundary.
APPROVED_FIELDS: frozenset[object] = frozenset(
    {
        SocketAttribute.family,
        SocketAttribute.local_address,
        SocketAttribute.remote_address,
        TLSAttribute.cipher,
        TLSAttribute.tls_version,
        TLSAttribute.alpn_protocol,
        TLSAttribute.peer_certificate_binary,
    }
)


@dataclass(frozen=True)
class PermissionRecord:
    """A grant bound to the concrete object identity, not a display name."""

    provider_id: str
    object_id: int
    attribute: str
    allowed_value: Any


@dataclass
class ApprovalDecision:
    allowed: bool
    reason: str
    peer: Any
    emitted: dict[str, Any]
    steps: list[str] = field(default_factory=list)
    evidence: list[AttributeEvidence] = field(default_factory=list)

    def transcript(self) -> str:
        lines = list(self.steps)
        lines.append(f"final_peer={self.peer!r}")
        lines.append(f"decision={'ALLOW' if self.allowed else 'DENY'}: {self.reason}")
        return "\n".join(lines)


class ApprovalPolicy:
    def __init__(self, grants: Iterable[PermissionRecord]) -> None:
        self._grants = tuple(grants)

    def grant_for(
        self,
        provider_id: str,
        object_id: int,
        attribute: str,
        value: Any,
        steps: list[str],
    ) -> bool:
        for grant in self._grants:
            if (
                grant.attribute == attribute
                and grant.allowed_value == value
            ):
                if grant.provider_id == provider_id and grant.object_id == object_id:
                    steps.append(
                        f"grant matched id-bound record {grant.provider_id}"
                        f"#{grant.object_id} for {attribute}"
                    )
                    return True

                # Same displayed name/value, different object: the grant must
                # not transfer. This is the cross-object borrowing guard.
                steps.append(
                    f"DENY at {attribute}: grant for {grant.provider_id}"
                    f"#{grant.object_id} cannot be borrowed by "
                    f"{provider_id}#{object_id}"
                )
                return False

        steps.append(f"DENY at {attribute}: no grant covers value {value!r}")
        return False


def approve_connection(
    stream: object,
    policy: ApprovalPolicy,
    *,
    call_log: Any | None = None,
    require_tls: bool = True,
) -> ApprovalDecision:
    steps: list[str] = []
    steps.append("1. collect getter mappings along the wrapper chain (wrap phase)")
    evidence = collect_evidence(
        stream, allowed_keys=set(APPROVED_FIELDS), call_log=call_log
    )
    for item in evidence:
        steps.append(f"   evidence: {explain_evidence(item)}")

    steps.append("2. resolve merge/override winners (selection phase)")
    by_name = {item.attribute: item for item in evidence}

    tls_cipher = by_name.get(attr_name(TLSAttribute.cipher))
    tls_cert = by_name.get(attr_name(TLSAttribute.peer_certificate_binary))
    if require_tls:
        if tls_cipher is None:
            steps.append("3. TLS gate: no TLS layer present on stream")
            return ApprovalDecision(
                False, "no TLS layer present on stream", None, {}, steps, evidence
            )
        if tls_cert is not None and not tls_cert.available:
            steps.append(
                "3. TLS gate: session evidence getter failed before handshake "
                f"({tls_cert.error})"
            )
            return ApprovalDecision(
                False,
                "TLS session not established: peer evidence unavailable "
                "before handshake",
                None,
                {},
                steps,
                evidence,
            )

    steps.append("3. invoke getters and bind each value to its concrete object")
    emitted: dict[str, Any] = {}
    for item in evidence:
        if not item.available:
            steps.append(f"   skip unavailable field {item.attribute}: {item.error}")
            continue

        owner = item.source_object
        if not policy.grant_for(
            item.selected_by,
            id(owner),
            item.attribute,
            item.value,
            steps,
        ):
            return ApprovalDecision(
                False,
                f"unauthorized value for {item.attribute}",
                None,
                emitted,
                steps,
                evidence,
            )
        emitted[item.attribute] = item.value

    peer = emitted.get(attr_name(SocketAttribute.remote_address))
    steps.append("4. authorization complete; emit only approved fields")
    return ApprovalDecision(
        True, "all materialized fields authorized", peer, emitted, steps, evidence
    )
