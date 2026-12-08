"""Data-access layer. Two ORM entry points, both idempotent.

* ``create_order_single``  -> the per-request ORM path.
* ``bulk_import_orders``   -> the batch ORM path with per-row receipts.

Consolidated writes resolve parents through the global identity triple, so a
legacy integer can never attach a child to another tenant's/shard's order.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal

from django.db import models, transaction, IntegrityError

from .archive.models import (
    BatchImport,
    BatchReceipt,
    LegacyOrder,
    LegacyOrderLine,
    Order,
    OrderLine,
)
from .identity import make_uid


@dataclass
class LineInput:
    line_no: int
    sku: str
    quantity: int = 1
    unit_price: Decimal = Decimal("0")
    # Shard-local primary key of the child. Defaults to line_no for callers that
    # treat the line position as the local identity; backfill passes the real pk.
    source_line_id: int | None = None


@dataclass
class OrderInput:
    tenant_id: str
    source_shard: str
    source_order_id: int
    order_number: str
    amount: Decimal = Decimal("0")
    lines: list[LineInput] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Legacy shard access
# --------------------------------------------------------------------------- #
def legacy_create_order(using: str, data: OrderInput) -> LegacyOrder:
    order = LegacyOrder(
        tenant_id=data.tenant_id,
        order_number=data.order_number,
        amount=data.amount,
    )
    order._shard = using
    order.save(using=using)
    # Stamp the shard-local integer the way the real legacy system mints it.
    data.source_order_id = order.pk
    for line in data.lines:
        legacy_line = LegacyOrderLine.objects.using(using).create(
            order=order,
            line_no=line.line_no,
            sku=line.sku,
            quantity=line.quantity,
            unit_price=line.unit_price,
        )
        # Preserve the child's true shard-local primary key.
        line.source_line_id = legacy_line.pk
    return order


def legacy_get_order(using: str, pk: int) -> LegacyOrder | None:
    # Pin the line prefetch to the same shard so child rows can never be read
    # from the other independent shard.
    line_qs = LegacyOrderLine.objects.using(using)
    return (
        LegacyOrder.objects.using(using)
        .filter(pk=pk)
        .prefetch_related(models.Prefetch("lines", queryset=line_qs))
        .first()
    )


# --------------------------------------------------------------------------- #
# Consolidated archive: idempotent single-row ORM entry point
# --------------------------------------------------------------------------- #
def _resolve_or_create_order(data: OrderInput) -> tuple[Order, bool]:
    uid = make_uid(data.tenant_id, data.source_shard, data.source_order_id)
    order, created = Order.objects.get_or_create(
        order_uid=uid,
        defaults={
            "tenant_id": data.tenant_id,
            "source_shard": data.source_shard,
            "source_order_id": data.source_order_id,
            "order_number": data.order_number,
            "amount": data.amount,
        },
    )
    if not created:
        # Idempotent replay: align mutable fields, never create a second parent.
        update_fields = []
        for fname in ("order_number", "amount"):
            if getattr(order, fname) != getattr(data, fname):
                setattr(order, fname, getattr(data, fname))
                update_fields.append(fname)
        if update_fields:
            order.save(update_fields=update_fields)
    return order, created


def create_order_single(data: OrderInput) -> tuple[Order, bool]:
    """Per-request ORM entry. Safe to retry; never duplicates or mis-attaches."""
    with transaction.atomic(using="default"):
        order, created = _resolve_or_create_order(data)
        for line in data.lines:
            # Bind the child to the parent resolved through the order's global
            # identity and upsert on (parent, line_no). Including the parent in
            # the lookup means two different orders' line_no 1 can never be
            # merged, while replaying the same order updates in place.
            source_line_id = (
                line.source_line_id
                if line.source_line_id is not None
                else line.line_no
            )
            OrderLine.objects.update_or_create(
                order=order,
                line_no=line.line_no,
                defaults={
                    "source_shard": data.source_shard,
                    "source_line_id": source_line_id,
                    "sku": line.sku,
                    "quantity": line.quantity,
                    "unit_price": line.unit_price,
                },
            )
        return order, created


def get_order_by_uid(order_uid: str) -> Order | None:
    return (
        Order.objects.filter(order_uid=order_uid)
        .prefetch_related("lines")
        .first()
    )


# --------------------------------------------------------------------------- #
# Consolidated archive: idempotent bulk ORM entry point with receipts
# --------------------------------------------------------------------------- #
@dataclass
class ReceiptRow:
    source_shard: str
    source_order_id: int
    status: str
    line_count: int
    detail: str = ""


def bulk_import_orders(
    tenant_id: str,
    source_shard: str,
    idempotency_key: str,
    batch_rows: list[OrderInput],
) -> tuple[BatchImport, list[ReceiptRow]]:
    """Bulk ORM entry. The whole batch is idempotent on ``idempotency_key``.

    Retrying after a target-side failure returns the *same* batch and receipts
    instead of inserting duplicate parents/children/receipts.
    """
    # Serialise concurrent first-runs of the same key; on conflict, return the
    # already-committed batch rather than raising to the caller.
    while True:
        try:
            with transaction.atomic(using="default"):
                batch = BatchImport(
                    tenant_id=tenant_id,
                    source_shard=source_shard,
                    idempotency_key=idempotency_key,
                    status="running",
                )
                batch.save()
                receipts: list[ReceiptRow] = []
                for data in batch_rows:
                    try:
                        with transaction.atomic(using="default", savepoint=True):
                            _order, created = create_order_single(data)
                            receipts.append(
                                ReceiptRow(
                                    source_shard=data.source_shard,
                                    source_order_id=data.source_order_id,
                                    status="created" if created else "replayed",
                                    line_count=len(data.lines),
                                )
                            )
                    except IntegrityError as exc:  # pragma: no cover - defensive
                        receipts.append(
                            ReceiptRow(
                                source_shard=data.source_shard,
                                source_order_id=data.source_order_id,
                                status="failed",
                                line_count=len(data.lines),
                                detail=str(exc)[:200],
                            )
                        )
                batch.status = "completed"
                batch.save(update_fields=["status"])
                _persist_receipts(batch, receipts)
                return batch, receipts
        except IntegrityError:
            existing = (
                BatchImport.objects.filter(idempotency_key=idempotency_key)
                .prefetch_related("receipts")
                .first()
            )
            if existing is not None:
                return existing, _load_receipts(existing)
            # Extremely unlikely: a conflicting different key. Retry the loop.


def _persist_receipts(batch: BatchImport, receipts: list[ReceiptRow]) -> None:
    objs = []
    for row in receipts:
        # Scope by tenant: the same (shard, source id) exists per tenant.
        order = Order.objects.get(
            tenant_id=batch.tenant_id,
            source_shard=row.source_shard,
            source_order_id=row.source_order_id,
        )
        objs.append(
            BatchReceipt(
                batch=batch,
                order=order,
                source_shard=row.source_shard,
                source_order_id=row.source_order_id,
                line_count=row.line_count,
                status=row.status,
                detail=row.detail,
            )
        )
    # ignore_conflicts turns a retry of the same batch into a no-op at the DB.
    BatchReceipt.objects.bulk_create(objs, ignore_conflicts=True)


def _load_receipts(batch: BatchImport) -> list[ReceiptRow]:
    return [
        ReceiptRow(
            source_shard=r.source_shard,
            source_order_id=r.source_order_id,
            status=r.status,
            line_count=r.line_count,
            detail=r.detail,
        )
        for r in batch.receipts.all()
    ]
