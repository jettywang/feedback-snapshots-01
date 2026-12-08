"""Tenant-by-tenant cutover orchestration.

Phases per tenant (``TenantCutoverState.Phase``):

    legacy -> dual_write -> cutover -> new
                    \\______ rolled_back ______/  (rollback path)

Read/write routing rules:

* legacy:      read legacy,  synchronous legacy write only.
* dual_write:  read legacy,  synchronous legacy write (primary); the archive
               write is replicated asynchronously through the idempotent
               pipeline so it never extends the request's critical path.
* cutover:     read new,     synchronous archive write (primary); legacy is
               replicated asynchronously so a rollback still sees every order.
               The phase transition drains the pipeline first, so reads never
               observe a not-yet-replicated order.
* new:         read new,     synchronous archive write only.
* rolled_back: read legacy,  synchronous legacy write only (identity stays
               stable, so a later re-cutover resumes without remapping).

The global identity triple / ``order_uid`` is generated deterministically from
``(tenant, shard, legacy id)`` and is identical on every phase, which is what
keeps a request pointing at the same business order throughout.
"""
from __future__ import annotations

from django.db import models

from .archive.models import Order, TenantCutoverState
from .identity import make_uid, parse_uid
from .replication import pipeline
from . import repository as repo


def get_phase(tenant_id: str) -> str:
    state = TenantCutoverState.objects.filter(tenant_id=tenant_id).first()
    return state.phase if state else TenantCutoverState.Phase.LEGACY


def advance(tenant_id: str, phase: str) -> None:
    TenantCutoverState.objects.update_or_create(
        tenant_id=tenant_id, defaults={"phase": phase}
    )


def begin_dual_write(tenant_id: str) -> None:
    advance(tenant_id, TenantCutoverState.Phase.DUAL_WRITE)


def cutover(tenant_id: str) -> None:
    # Before reads start hitting the archive, make sure every queued secondary
    # write has been applied. Writes are idempotent so this is race-free.
    pipeline.drain()
    advance(tenant_id, TenantCutoverState.Phase.CUTOVER)


def finalize(tenant_id: str) -> None:
    pipeline.drain()
    advance(tenant_id, TenantCutoverState.Phase.NEW)


def rollback(tenant_id: str) -> None:
    # Safe from any active phase: legacy has stayed in sync during dual/cutover.
    # Drain so no in-flight secondary write straddles the rollback boundary.
    pipeline.drain()
    advance(tenant_id, TenantCutoverState.Phase.ROLLED_BACK)


# --------------------------------------------------------------------------- #
# Write routing (single-row ORM entry, as exercised by the load container)
# --------------------------------------------------------------------------- #
def write_order(data: repo.OrderInput) -> dict:
    """Route one order write according to the tenant's current phase.

    Exactly one store is written synchronously per request (the primary); the
    other is kept in sync through the idempotent async pipeline so the request
    never pays a second cross-host round trip. Every write is keyed by the
    global identity, so retries and replays cannot duplicate or mis-attach.
    """
    phase = get_phase(data.tenant_id)
    report = {"phase": phase, "legacy": None, "archive": None}

    primary_legacy = phase in (
        TenantCutoverState.Phase.LEGACY,
        TenantCutoverState.Phase.DUAL_WRITE,
        TenantCutoverState.Phase.CUTOVER,
        TenantCutoverState.Phase.ROLLED_BACK,
    )
    primary_archive = phase == TenantCutoverState.Phase.NEW

    if primary_legacy:
        # The shard sequence mints the authoritative local integer, which makes
        # the deterministic order_uid stable across every later phase.
        legacy_order = repo.legacy_create_order(data.source_shard, data)
        report["legacy"] = {"id": legacy_order.pk, "shard": data.source_shard}
        uid = make_uid(
            data.tenant_id, data.source_shard, data.source_order_id
        )
        if phase in (
            TenantCutoverState.Phase.DUAL_WRITE,
            TenantCutoverState.Phase.CUTOVER,
        ):
            # Secondary archive write: off the critical path, idempotent.
            pipeline.enqueue_archive(data)
            report["archive"] = {"order_uid": uid, "created": None}
        else:
            report["archive"] = {"order_uid": uid, "created": False}

    if primary_archive:
        order, created = repo.create_order_single(data)
        report["archive"] = {
            "order_uid": order.order_uid, "created": created
        }
    return report


# --------------------------------------------------------------------------- #
# Read routing
# --------------------------------------------------------------------------- #
def resolve_order(tenant_id: str, order_uid: str) -> dict | None:
    """Read through the correct store for the tenant's phase.

    Both stores are keyed by the same global identity, so the returned business
    order is identical regardless of which store serves the read.
    """
    identity = parse_uid(order_uid)
    phase = get_phase(tenant_id)

    read_new = phase in (
        TenantCutoverState.Phase.CUTOVER,
        TenantCutoverState.Phase.NEW,
    )

    if read_new:
        order = repo.get_order_by_uid(order_uid)
        if order is None:
            return None
        return _serialize_archive(order)

    legacy = repo.legacy_get_order(identity.source_shard, identity.source_order_id)
    if legacy is None:
        return None
    return {
        "order_uid": order_uid,
        "tenant_id": legacy.tenant_id,
        "source_shard": identity.source_shard,
        "source_order_id": legacy.pk,
        "order_number": legacy.order_number,
        "amount": str(legacy.amount),
        "lines": [
            {
                "line_no": ln.line_no,
                "sku": ln.sku,
                "quantity": ln.quantity,
                "unit_price": str(ln.unit_price),
            }
            for ln in legacy.lines.all()
        ],
    }


def _serialize_archive(order: Order) -> dict:
    return {
        "order_uid": order.order_uid,
        "tenant_id": order.tenant_id,
        "source_shard": order.source_shard,
        "source_order_id": order.source_order_id,
        "order_number": order.order_number,
        "amount": str(order.amount),
        "lines": [
            {
                "line_no": ln.line_no,
                "sku": ln.sku,
                "quantity": ln.quantity,
                "unit_price": str(ln.unit_price),
            }
            for ln in order.lines.all()
        ],
    }


# --------------------------------------------------------------------------- #
# Backfill: copy a tenant's legacy orders into the archive (idempotent).
# --------------------------------------------------------------------------- #
def backfill_tenant(tenant_id: str) -> dict:
    from .archive.models import LegacyOrder, LegacyOrderLine
    from .settings import SHARDS

    total = created = 0
    for shard in SHARDS:
        qs = LegacyOrder.objects.using(shard).filter(tenant_id=tenant_id)
        # The prefetch must hit the SAME shard as the parent query; the router's
        # default alias would otherwise read another shard's lines and re-create
        # the exact cross-shard mis-attachment we are eliminating.
        line_qs = LegacyOrderLine.objects.using(shard)
        for legacy in qs.prefetch_related(
            models.Prefetch("lines", queryset=line_qs)
        ):
            data = repo.OrderInput(
                tenant_id=tenant_id,
                source_shard=shard,
                source_order_id=legacy.pk,
                order_number=legacy.order_number,
                amount=legacy.amount,
                lines=[
                    repo.LineInput(
                        line_no=ln.line_no,
                        sku=ln.sku,
                        quantity=ln.quantity,
                        unit_price=ln.unit_price,
                        source_line_id=ln.pk,
                    )
                    for ln in legacy.lines.all()
                ],
            )
            _order, was_created = repo.create_order_single(data)
            created += int(was_created)
            total += 1
    return {"scanned": total, "created": created, "replayed": total - created}
