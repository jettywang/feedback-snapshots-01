"""Persistent models for the order-archive cutover.

Design rule that prevents the primary-key collision bug:

* Each legacy shard mints its own integer primary keys, so the same integer
  identifies *different* business orders in shard A and shard B.
* The consolidated database therefore never treats a bare legacy integer as a
  global identity. Every migrated order keeps the triple
  ``(source_shard, source_order_id, tenant_id)`` plus an immutable
  ``order_uid`` that is handed back to callers. Children and batch receipts
  resolve their parent through that global identity, never through a raw int.
* Every write path (single-row ORM entry and bulk ORM entry) is idempotent
  via natural unique keys, so retries after a target-side failure cannot leave
  duplicates or attach a line to the wrong parent.
"""
from django.db import models


class Shard(models.TextChoices):
    A = "shard_a", "Legacy shard A"
    B = "shard_b", "Legacy shard B"


class LegacyOrder(models.Model):
    """An order as stored inside one independent legacy shard.

    The local ``id`` is only unique *within this shard*. The same value exists
    independently in the other shard and means a different order there.
    """

    tenant_id = models.CharField(max_length=32)
    order_number = models.CharField(max_length=64)
    amount = models.DecimalField(max_digits=14, decimal_places=2, default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        app_label = "archive"
        db_table = "legacy_order"
        # Natural identity *inside* one shard; deliberately not global.
        unique_together = [("tenant_id", "order_number")]


class LegacyOrderLine(models.Model):
    order = models.ForeignKey(
        LegacyOrder, on_delete=models.CASCADE, related_name="lines"
    )
    # The shard-local primary key of this line, unique only within its shard.
    # Kept explicitly so the archive can preserve the child's true identity.
    line_no = models.PositiveIntegerField()
    sku = models.CharField(max_length=64)
    quantity = models.PositiveIntegerField(default=1)
    unit_price = models.DecimalField(max_digits=14, decimal_places=2, default=0)

    class Meta:
        app_label = "archive"
        db_table = "legacy_order_line"
        unique_together = [("order", "line_no")]


class Order(models.Model):
    """The canonical, globally-unique order in the consolidated archive."""

    # Surrogate key owned by the new database; never assumed equal to a legacy id.
    tenant_id = models.CharField(max_length=32, db_index=True)
    source_shard = models.CharField(max_length=16, choices=Shard.choices)
    source_order_id = models.BigIntegerField()
    # Immutable external identifier a request always resolves to the same order.
    order_uid = models.CharField(max_length=64, unique=True)
    order_number = models.CharField(max_length=64)
    amount = models.DecimalField(max_digits=14, decimal_places=2, default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        app_label = "archive"
        db_table = "archive_order"
        constraints = [
            # The real global identity is the full triple. The same legacy
            # integer is fine when it comes from a different shard OR a
            # different tenant; only the identical triple is a duplicate.
            models.UniqueConstraint(
                fields=["tenant_id", "source_shard", "source_order_id"],
                name="uq_order_global_identity",
            ),
            models.UniqueConstraint(
                fields=["tenant_id", "order_number"],
                name="uq_order_tenant_number",
            ),
        ]
        indexes = [
            models.Index(
                fields=["tenant_id", "source_shard", "source_order_id"],
                name="ix_order_identity_lookup",
            )
        ]


class OrderLine(models.Model):
    order = models.ForeignKey(Order, on_delete=models.CASCADE, related_name="lines")
    # Redundant but stored so a child row can never be mistaken across shards.
    source_shard = models.CharField(max_length=16, choices=Shard.choices)
    source_line_id = models.BigIntegerField()
    line_no = models.PositiveIntegerField()
    sku = models.CharField(max_length=64)
    quantity = models.PositiveIntegerField(default=1)
    unit_price = models.DecimalField(max_digits=14, decimal_places=2, default=0)

    class Meta:
        app_label = "archive"
        db_table = "archive_order_line"
        constraints = [
            # A line is unique within its parent order by its position
            # (line_no). Including the parent surrogate means lines from two
            # different orders can both legitimately use line_no 1 / local
            # source id 1 without ever colliding or being merged, while a
            # retried import of the same order updates instead of inserting.
            models.UniqueConstraint(
                fields=["order", "line_no"], name="uq_line_order_lineno"
            ),
        ]
        indexes = [
            # Kept for reconciliation lookups by the child's source identity.
            models.Index(
                fields=["source_shard", "source_line_id"],
                name="ix_line_source_identity",
            ),
        ]


class BatchImport(models.Model):
    """A bulk-import batch. Its client token makes the whole batch idempotent."""

    tenant_id = models.CharField(max_length=32)
    source_shard = models.CharField(max_length=16, choices=Shard.choices)
    idempotency_key = models.CharField(max_length=64, unique=True)
    status = models.CharField(max_length=16, default="pending")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        app_label = "archive"
        db_table = "archive_batch_import"


class BatchReceipt(models.Model):
    """Per-row receipt for a bulk import, used for line-by-line reconciliation."""

    batch = models.ForeignKey(
        BatchImport, on_delete=models.CASCADE, related_name="receipts"
    )
    order = models.ForeignKey(
        Order, on_delete=models.CASCADE, related_name="batch_receipts"
    )
    source_order_id = models.BigIntegerField()
    source_shard = models.CharField(max_length=16, choices=Shard.choices)
    line_count = models.PositiveIntegerField(default=0)
    status = models.CharField(max_length=16)
    detail = models.TextField(blank=True, default="")

    class Meta:
        app_label = "archive"
        db_table = "archive_batch_receipt"
        constraints = [
            # One receipt per business order per batch: retries never duplicate.
            models.UniqueConstraint(
                fields=["batch", "source_shard", "source_order_id"],
                name="uq_receipt_batch_order",
            )
        ]


class TenantCutoverState(models.Model):
    """Per-tenant cutover phase. Drives request routing atomically."""

    class Phase(models.TextChoices):
        LEGACY = "legacy", "Serving legacy shards only"
        DUAL_WRITE = "dual_write", "Writes to both, reads legacy"
        CUTOVER = "cutover", "Writes to both, reads new archive"
        NEW = "new", "Serving consolidated archive only"
        ROLLED_BACK = "rolled_back", "Back on legacy after a rollback"

    tenant_id = models.CharField(max_length=32, unique=True)
    phase = models.CharField(
        max_length=16, choices=Phase.choices, default=Phase.LEGACY
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "archive"
        db_table = "archive_cutover_state"
