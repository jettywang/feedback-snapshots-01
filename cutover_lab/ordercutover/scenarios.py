"""End-to-end scenario helpers shared by functional and stress verification."""
from __future__ import annotations

import random
from decimal import Decimal

from . import cutover, repository as repo
from .identity import make_uid
from .settings import SHARD_A, SHARD_B


def seed_colliding_legacy(tenant_id: str) -> dict:
    """Create the same local primary key in both independent shards.

    Both shards independently mint order id ``1`` (and line ids) for *different*
    business orders. This is the exact collision that caused mis-attachment.
    """
    data_a = repo.OrderInput(
        tenant_id=tenant_id,
        source_shard=SHARD_A,
        source_order_id=0,  # assigned by the shard sequence
        order_number="ORD-A-1",
        amount=Decimal("100.00"),
        lines=[repo.LineInput(1, "SKU-A1", 2, Decimal("50.00"))],
    )
    data_b = repo.OrderInput(
        tenant_id=tenant_id,
        source_shard=SHARD_B,
        source_order_id=0,
        order_number="ORD-B-1",
        amount=Decimal("200.00"),
        lines=[repo.LineInput(1, "SKU-B1", 1, Decimal("200.00"))],
    )
    legacy_a = repo.legacy_create_order(SHARD_A, data_a)
    legacy_b = repo.legacy_create_order(SHARD_B, data_b)
    assert legacy_a.pk == legacy_b.pk, "shards must mint the same local integer"
    return {
        "colliding_id": legacy_a.pk,
        "uid_a": make_uid(tenant_id, SHARD_A, legacy_a.pk),
        "uid_b": make_uid(tenant_id, SHARD_B, legacy_b.pk),
        "data_a": data_a,
        "data_b": data_b,
    }


def cross_tenant_write_phase(tenant_ids: list[str], rng: random.Random) -> dict:
    """Interleaved writes from >=2 tenants through the routed single entry."""
    counters = {t: 0 for t in tenant_ids}
    uids = []
    shards = (SHARD_A, SHARD_B)
    for _ in range(40):
        tenant = rng.choice(tenant_ids)
        shard = rng.choice(shards)
        counters[tenant] += 1
        data = repo.OrderInput(
            tenant_id=tenant,
            source_shard=shard,
            source_order_id=0,
            order_number=f"{tenant}-{shard}-{counters[tenant]}",
            amount=Decimal("9.99"),
            lines=[repo.LineInput(1, "SKU-X", 1, Decimal("9.99"))],
        )
        report = cutover.write_order(data)
        uids.append(report["archive"]["order_uid"])
    return {"counters": counters, "uids": uids}
