"""The two defusedxml catalog entries sharing one partition check.

Entry points
------------
:func:`parse_tree`
    Whole-tree path ("全部读完"): defusedxml parses the complete ordinary XML
    document into an ElementTree, then every direct child of a partition block
    is checked with the shared policy.

:func:`parse_stream`
    Segment path ("逐段"): defusedxml's ``iterparse`` emits start/end events.
    A block/partition stack tracks the enclosing partition; an entry is
    evaluated at its ``end`` event only -- at that point the parser has
    resolved the element's expanded name under the prefix bindings in scope
    and all field children are available ("信息齐备时才交付").

Protection settings
-------------------
Both entries use :mod:`defusedxml.ElementTree` and forward the caller's
``forbid_dtd`` / ``forbid_entities`` / ``forbid_external`` settings (the
defusedxml defaults are preserved when the caller does not override them).
When a caller supplies its own ``parser`` instance it is used as-is, so the
caller's parsing protection configuration is never replaced.

Delivered :class:`~catalog_partition.model.Delivery` objects are frozen value
snapshots; a later block rebinding the same display prefix cannot alter
records already handed to the sink.
"""
from __future__ import annotations

import io
import os
from typing import Any, BinaryIO, List, Union

from defusedxml.ElementTree import fromstring as _defused_fromstring
from defusedxml.ElementTree import iterparse as _defused_iterparse
from defusedxml.ElementTree import parse as _defused_parse

from .model import Delivery
from .policy import DEFAULT_POLICY, PARTITION_ATTR, CatalogPolicy, split_clark

Source = Union[bytes, bytearray, BinaryIO, os.PathLike]

# Mirror defusedxml.ElementTree's own protection defaults.
DEFAULT_FORBID_DTD = False
DEFAULT_FORBID_ENTITIES = True
DEFAULT_FORBID_EXTERNAL = True


class IngestSink:
    """The ingestion job (入库作业) that collects approved segments.

    It exposes the ``deliver`` method expected by :func:`parse_stream` and is
    also callable, so a plain function works as a sink too.
    """

    def __init__(self) -> None:
        self.records: List[Delivery] = []

    def deliver(self, delivery: Delivery) -> Delivery:
        self.records.append(delivery)
        return delivery

    def __call__(self, delivery: Delivery) -> None:
        self.deliver(delivery)

    def __len__(self) -> int:
        return len(self.records)


def read_bytes(source: Source) -> bytes:
    """Normalize bytes / bytearray / path / binary file-like input to bytes."""
    if isinstance(source, (bytes, bytearray)):
        return bytes(source)
    if isinstance(source, os.PathLike):
        with open(source, "rb") as handle:
            return handle.read()
    data = source.read()
    if isinstance(data, str):
        return data.encode("utf-8")
    return bytes(data)


def _coerce_stream_source(source: Source):
    if isinstance(source, (bytes, bytearray)):
        return io.BytesIO(bytes(source))
    if isinstance(source, os.PathLike):
        return io.BytesIO(read_bytes(source))
    return source


def _protection_kwargs(
    forbid_dtd: bool,
    forbid_entities: bool,
    forbid_external: bool,
) -> dict:
    return {
        "forbid_dtd": forbid_dtd,
        "forbid_entities": forbid_entities,
        "forbid_external": forbid_external,
    }


def build_delivery(
    sequence: int,
    partition_id: str,
    block_id: str,
    entry_element: Any,
) -> Delivery:
    """Snapshot one parsed entry element into a frozen delivery record.

    Shared by the tree and stream paths so field extraction and expanded-name
    handling can never diverge between the two entries.
    """
    namespace, local_name = split_clark(entry_element.tag)
    fields = {}
    for child in entry_element:
        if isinstance(child.tag, str):
            fields[child.tag] = child.text or ""
    return Delivery(
        sequence=sequence,
        partition_id=partition_id,
        block_id=block_id,
        entry_id=entry_element.get("id", ""),
        name=entry_element.tag,
        namespace=namespace,
        local_name=local_name,
        fields=fields,
    )


def release_consumed(entry_element: Any, parent_element: Any) -> None:
    """Detach and clear a consumed stream entry to bound memory.

    All data has already been copied into a :class:`Delivery` snapshot.
    """
    if parent_element is not None:
        try:
            parent_element.remove(entry_element)
        except (ValueError, AttributeError):
            pass
    entry_element.clear()


def _dispatch_sink(sink: Any, delivery: Delivery) -> None:
    if sink is None:
        return
    deliver = getattr(sink, "deliver", None)
    if callable(deliver):
        deliver(delivery)
    else:
        sink(delivery)


def parse_tree(
    source: Source,
    policy: CatalogPolicy = DEFAULT_POLICY,
    *,
    parser: Any = None,
    forbid_dtd: bool = DEFAULT_FORBID_DTD,
    forbid_entities: bool = DEFAULT_FORBID_ENTITIES,
    forbid_external: bool = DEFAULT_FORBID_EXTERNAL,
) -> List[Delivery]:
    """Read the whole catalog tree and return approved deliveries.

    The complete document is parsed through defusedxml first; partition
    checks then run over every direct child of each ``partition`` block using
    the shared policy.
    """
    data = read_bytes(source)
    if parser is not None:
        # A caller-supplied parser carries its own protection configuration;
        # use it verbatim instead of constructing a new protected parser.
        root = _defused_parse(io.BytesIO(data), parser=parser)
    else:
        root = _defused_fromstring(
            data,
            **_protection_kwargs(forbid_dtd, forbid_entities, forbid_external),
        )

    deliveries: List[Delivery] = []
    sequence = 0
    for block in root.iter():
        partition_id = block.get(PARTITION_ATTR)
        if partition_id is None:
            continue
        block_id = block.get("id", "")
        for entry_element in block:
            if not isinstance(entry_element.tag, str):
                continue
            decision = policy.authorize(partition_id, entry_element.tag)
            if not decision.allowed:
                continue
            sequence += 1
            deliveries.append(
                build_delivery(sequence, partition_id, block_id, entry_element)
            )
    return deliveries


def parse_stream(
    source: Source,
    policy: CatalogPolicy = DEFAULT_POLICY,
    sink: Any = None,
    *,
    parser: Any = None,
    forbid_dtd: bool = DEFAULT_FORBID_DTD,
    forbid_entities: bool = DEFAULT_FORBID_ENTITIES,
    forbid_external: bool = DEFAULT_FORBID_EXTERNAL,
    release_nodes: bool = True,
) -> List[Delivery]:
    """Read the catalog segment by segment and deliver approved entries.

    Each entry is evaluated at its ``end`` event (information complete).
    Approved snapshots are appended to the returned list and handed to
    ``sink`` immediately.  Earlier reports are frozen and never revised by
    later blocks.
    """
    stream_source = _coerce_stream_source(source)
    if parser is None:
        context = _defused_iterparse(
            stream_source,
            events=("start", "end"),
            **_protection_kwargs(forbid_dtd, forbid_entities, forbid_external),
        )
    else:
        context = _defused_iterparse(
            stream_source, events=("start", "end"), parser=parser
        )

    stack: List[Any] = []
    deliveries: List[Delivery] = []
    sequence = 0

    for event, element in context:
        if event == "start":
            stack.append(element)
            continue

        # end event: event nesting is balanced, so the ended element is top.
        if stack:
            stack.pop()
        parent = stack[-1] if stack else None
        partition_id = (
            parent.get(PARTITION_ATTR) if parent is not None else None
        )
        if partition_id is None:
            # End of a field, of a non-partition element, or of a block/root.
            continue

        # The ended element is a direct child of a partition block, hence a
        # catalog entry candidate.  Its tag is already the expanded Clark
        # name resolved under the prefix bindings in scope for this element.
        block_id = parent.get("id", "")
        decision = policy.authorize(partition_id, element.tag)
        if decision.allowed:
            sequence += 1
            delivery = build_delivery(
                sequence, partition_id, block_id, element
            )
            deliveries.append(delivery)
            _dispatch_sink(sink, delivery)

        if release_nodes:
            release_consumed(element, parent)

    return deliveries


# Descriptive aliases matching the task language ("全部读完" / "逐段读取").
read_catalog_tree = parse_tree
read_catalog_segments = parse_stream
