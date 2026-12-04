"""Two defusedxml ingestion entries producing the same index contract.

* :func:`parse_tree` keeps the whole XML tree in memory and walks it afterwards.
* :func:`parse_stream` uses ``iterparse`` events and clears each record element
  once it has been consumed, keeping memory bounded for large corpora.

Both entries return :class:`~ingest_regression.model.IndexRecord` values keyed
by full Clark-notation tags, so same-local-name fields in different namespaces
stay distinct.
"""
from __future__ import annotations

from typing import BinaryIO, List, Union

from defusedxml.ElementTree import fromstring, iterparse

from .model import BODY_TAG, ID_TAG, RECORD_TAG, IndexRecord

Source = Union[bytes, BinaryIO]


def parse_tree(source: Source) -> List[IndexRecord]:
    if hasattr(source, "read"):
        data = source.read()
    else:
        data = source
    root = fromstring(data)
    return [_index_from_element(element) for element in root.findall(RECORD_TAG)]


def parse_stream(source: Source) -> List[IndexRecord]:
    context = iterparse(source, events=("start", "end"))
    root = None
    indexed: List[IndexRecord] = []
    for event, element in context:
        if event == "start":
            if root is None:
                root = element
            continue
        if element.tag == RECORD_TAG:
            indexed.append(_index_from_element(element))
            # Release the consumed node per the iterparse calling convention.
            release_element(element, root)
    return indexed


def release_element(element, root) -> None:
    """Clear a consumed record and detach it from the retained root."""
    element.clear()
    if root is not None:
        root.clear()


def _index_from_element(record_element) -> IndexRecord:
    fields = {}
    for child in record_element:
        if child.tag == BODY_TAG:
            fields[BODY_TAG] = _mixed_text(child)
        else:
            fields[child.tag] = child.text or ""
    return IndexRecord(record_id=fields.get(ID_TAG, ""), fields=fields)


def _mixed_text(element) -> str:
    """Concatenate element text and each child's tail.

    Layout whitespace lives between record/field elements, never inside a body,
    so every fragment here is business-meaningful and must be retained.
    """
    parts = [element.text or ""]
    for child in element:
        parts.append(child.text or "")
        parts.append(child.tail or "")
    return "".join(parts)
