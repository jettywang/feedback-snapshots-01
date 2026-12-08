"""Stable global identity for business orders across the cutover.

A request must resolve to the same business order before, during and after the
cutover (and after a rollback). A bare legacy integer cannot do that because it
collides across shards, so every external reference is the *identity triple*
rendered as an opaque, deterministic ``order_uid``.
"""
from dataclasses import dataclass

UID_PREFIX = "ord"


@dataclass(frozen=True)
class OrderIdentity:
    source_shard: str
    source_order_id: int
    tenant_id: str

    def to_uid(self) -> str:
        # Deterministic and collision-free because the triple is globally unique.
        return f"{UID_PREFIX}:{self.tenant_id}:{self.source_shard}:{self.source_order_id}"


def make_uid(tenant_id: str, source_shard: str, source_order_id: int) -> str:
    return OrderIdentity(source_shard, int(source_order_id), tenant_id).to_uid()


def parse_uid(order_uid: str) -> OrderIdentity:
    parts = order_uid.split(":")
    if len(parts) != 4 or parts[0] != UID_PREFIX:
        raise ValueError(f"malformed order_uid: {order_uid!r}")
    _prefix, tenant_id, source_shard, raw_id = parts
    return OrderIdentity(
        source_shard=source_shard,
        source_order_id=int(raw_id),
        tenant_id=tenant_id,
    )
