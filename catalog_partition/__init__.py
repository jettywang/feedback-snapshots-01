"""catalog_partition: unified partition checks for two defusedxml catalog paths.

The package implements the task scenario as a self-contained regression target:

* :mod:`catalog_partition.policy` -- the single shared
  ``(partition, expanded name)`` authorization check;
* :mod:`catalog_partition.model` -- the independent short-catalog source model
  and oracle;
* :mod:`catalog_partition.render` -- equivalent ordinary-XML prefix layouts
  (same prefix rebound to different namespaces, distinct prefixes, default
  namespaces, renamed shared prefix);
* :mod:`catalog_partition.ingest` -- the whole-tree entry (:func:`parse_tree`)
  and the segment entry (:func:`parse_stream`) that both use the shared policy
  and preserve defusedxml protection settings;
* :mod:`catalog_partition.compare` -- item-by-item oracle comparison;
* :mod:`catalog_partition.stubs` -- a deliberately broken prefix-only early
  stream used to prove the regression suite has teeth.

Run the checks with ``pytest catalog_partition/`` or the live demo with
``python -m catalog_partition.demo``.
"""
from .compare import (
    FIELD_MISMATCH,
    IDENTITY_MISMATCH,
    MISSING_DELIVERY,
    ORDER_MISMATCH,
    UNEXPECTED_DELIVERY,
    Mismatch,
    compare_deliveries,
    format_mismatches,
)
from .ingest import (
    IngestSink,
    build_delivery,
    parse_stream,
    parse_tree,
    read_catalog_segments,
    read_catalog_tree,
    release_consumed,
)
from .model import (
    CANONICAL_MODEL,
    EXPECTED_KEYS,
    Delivery,
    CatalogModel,
    EntryModel,
    FieldModel,
    PartitionModel,
    clark,
    expected_key_sequence,
    oracle_deliveries,
)
from .policy import (
    BLOCK_ID_ATTR,
    CANONICAL_LICENSES,
    DEFAULT_POLICY,
    ENTRY_ID_ATTR,
    NS_ALPHA,
    NS_BETA,
    NS_COMMON,
    NS_ROOT,
    PARTITION_ATTR,
    CatalogPolicy,
    Decision,
    PartitionLicense,
    split_clark,
)
from .render import (
    DEFAULT_NAMESPACES,
    DISTINCT_PREFIXES,
    RENAMED_SHARED_PREFIX,
    REBIND_SHARED_PREFIX,
    RENDER_STYLES,
    Layout,
    random_layout,
    render_catalog,
)
from .stubs import naive_prefix_stream

__all__ = [
    "BLOCK_ID_ATTR",
    "CANONICAL_LICENSES",
    "CANONICAL_MODEL",
    "DEFAULT_NAMESPACES",
    "DEFAULT_POLICY",
    "DISTINCT_PREFIXES",
    "ENTRY_ID_ATTR",
    "EXPECTED_KEYS",
    "FIELD_MISMATCH",
    "IDENTITY_MISMATCH",
    "IngestSink",
    "Layout",
    "MISSING_DELIVERY",
    "Mismatch",
    "NS_ALPHA",
    "NS_BETA",
    "NS_COMMON",
    "NS_ROOT",
    "ORDER_MISMATCH",
    "PARTITION_ATTR",
    "CatalogModel",
    "CatalogPolicy",
    "Decision",
    "Delivery",
    "EntryModel",
    "FieldModel",
    "PartitionLicense",
    "PartitionModel",
    "RENAMED_SHARED_PREFIX",
    "REBIND_SHARED_PREFIX",
    "RENDER_STYLES",
    "UNEXPECTED_DELIVERY",
    "build_delivery",
    "clark",
    "compare_deliveries",
    "expected_key_sequence",
    "format_mismatches",
    "naive_prefix_stream",
    "oracle_deliveries",
    "parse_stream",
    "parse_tree",
    "random_layout",
    "read_catalog_segments",
    "read_catalog_tree",
    "release_consumed",
    "render_catalog",
    "split_clark",
]
