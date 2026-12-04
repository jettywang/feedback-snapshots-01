"""Independent short-catalog source model and acceptance oracle.

The model is authored from the scenario itself, never from parser output.
Renderers in :mod:`catalog_partition.render` produce equivalent ordinary-XML
spellings from it, and :func:`oracle_deliveries` computes the exact delivery
scope the shared policy implies.  Both reading entries are checked against
this oracle item by item.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

from .policy import (
    DEFAULT_POLICY,
    NS_ALPHA,
    NS_BETA,
    NS_COMMON,
    NS_ROOT,
    CatalogPolicy,
)


def clark(namespace: str, local_name: str) -> str:
    """Build the Clark notation tag ElementTree exposes."""
    return "{%s}%s" % (namespace, local_name)


@dataclass(frozen=True)
class FieldModel:
    """One simple text field of a catalog entry."""

    local_name: str
    value: str


@dataclass(frozen=True)
class EntryModel:
    """One catalog item as it exists in the source directory."""

    partition_id: str
    block_id: str
    namespace: str
    local_name: str
    entry_id: str
    fields: Tuple[FieldModel, ...] = ()


@dataclass(frozen=True)
class PartitionModel:
    """One partition block (a supplier's section of the directory)."""

    partition_id: str
    block_id: str
    namespace: str
    # Display prefix used for this block in the shared-prefix rendering.
    # Alpha and beta deliberately share the same string ("cat").
    shared_prefix: str
    entries: Tuple[EntryModel, ...]


@dataclass(frozen=True)
class CatalogModel:
    """The complete short catalog handed to both reading entries."""

    root_namespace: str
    partitions: Tuple[PartitionModel, ...]

    def entries_in_order(self) -> Tuple[EntryModel, ...]:
        return tuple(
            entry
            for partition in self.partitions
            for entry in partition.entries
        )


@dataclass(frozen=True)
class Delivery:
    """One approved item handed to the ingestion job.

    Records are frozen snapshots built at delivery time: later parser events
    (including a later block rebinding a prefix) cannot relabel or mutate an
    already reported delivery.  ``fields`` is keyed by expanded Clark tag.
    """

    sequence: int
    partition_id: str
    block_id: str
    entry_id: str
    name: str
    namespace: str | None
    local_name: str
    fields: Dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        """Stable identity of a delivered item within the catalog."""
        return "%s:%s" % (self.partition_id, self.entry_id)


# The canonical "same short directory": eight candidate items across three
# partition blocks.  Alpha and beta reuse display prefix ``cat`` under different
# namespaces; the common block is the shared directory section elsewhere.
CANONICAL_MODEL = CatalogModel(
    root_namespace=NS_ROOT,
    partitions=(
        PartitionModel(
            partition_id="alpha",
            block_id="supplier-alpha",
            namespace=NS_ALPHA,
            shared_prefix="cat",
            entries=(
                EntryModel(
                    "alpha", "supplier-alpha", NS_ALPHA, "entry", "A-101",
                    (
                        FieldModel("title", "Alpha deep-groove bearing"),
                        FieldModel("sku", "AL-BRG-001"),
                    ),
                ),
                EntryModel(
                    "alpha", "supplier-alpha", NS_ALPHA, "entry", "A-102",
                    (
                        FieldModel("title", "Alpha rubber gasket"),
                        FieldModel("sku", "AL-GSK-002"),
                    ),
                ),
                EntryModel(
                    "alpha", "supplier-alpha", NS_ALPHA, "draft", "A-103",
                    (
                        FieldModel("title", "Alpha unfinished draft"),
                        FieldModel("sku", "AL-DFT-003"),
                    ),
                ),
            ),
        ),
        PartitionModel(
            partition_id="common",
            block_id="shared-catalog",
            namespace=NS_COMMON,
            shared_prefix="com",
            entries=(
                EntryModel(
                    "common", "shared-catalog", NS_COMMON, "entry", "C-201",
                    (
                        FieldModel("title", "Shared multi-purpose lubricant"),
                        FieldModel("sku", "CM-LUB-201"),
                    ),
                ),
                EntryModel(
                    "common", "shared-catalog", NS_COMMON, "shared", "C-202",
                    (
                        FieldModel("title", "Shared pallet dimension sheet"),
                        FieldModel("sku", "CM-PLT-202"),
                    ),
                ),
            ),
        ),
        PartitionModel(
            partition_id="beta",
            block_id="supplier-beta",
            namespace=NS_BETA,
            shared_prefix="cat",
            entries=(
                EntryModel(
                    "beta", "supplier-beta", NS_BETA, "entry", "B-301",
                    (
                        FieldModel("title", "Beta stainless valve"),
                        FieldModel("sku", "BE-VLV-301"),
                    ),
                ),
                EntryModel(
                    "beta", "supplier-beta", NS_BETA, "listing", "B-302",
                    (
                        FieldModel("title", "Beta manifold listing"),
                        FieldModel("sku", "BE-LST-302"),
                    ),
                ),
                EntryModel(
                    "beta", "supplier-beta", NS_BETA, "entry", "B-303",
                    (
                        FieldModel("title", "Beta sealing ring"),
                        FieldModel("sku", "BE-SEAL-303"),
                    ),
                ),
            ),
        ),
    ),
)

# Exact real deliveries the scenario implies, in document order.  The two
# same-spelled ``cat:entry`` items in beta are denied by beta's own license;
# beta's admitted ``cat:listing`` (B-302) is the fifth delivery.
EXPECTED_KEYS: Tuple[str, ...] = (
    "alpha:A-101",
    "alpha:A-102",
    "common:C-201",
    "common:C-202",
    "beta:B-302",
)


def oracle_deliveries(
    model: CatalogModel,
    policy: CatalogPolicy = DEFAULT_POLICY,
) -> List[Delivery]:
    """Compute the expected delivery list purely from model + shared policy."""
    expected: List[Delivery] = []
    sequence = 0
    for entry in model.entries_in_order():
        expanded_name = clark(entry.namespace, entry.local_name)
        decision = policy.authorize(entry.partition_id, expanded_name)
        if not decision.allowed:
            continue
        sequence += 1
        expected.append(
            Delivery(
                sequence=sequence,
                partition_id=entry.partition_id,
                block_id=entry.block_id,
                entry_id=entry.entry_id,
                name=expanded_name,
                namespace=entry.namespace,
                local_name=entry.local_name,
                fields={
                    clark(entry.namespace, field.local_name): field.value
                    for field in entry.fields
                },
            )
        )
    return expected


def expected_key_sequence(deliveries: Sequence[Delivery]) -> List[str]:
    return [delivery.key for delivery in deliveries]
