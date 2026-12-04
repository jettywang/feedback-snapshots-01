"""Deliberately broken streaming entries used as regression targets.

These stubs mimic the shape of :func:`ingest_regression.ingest.parse_stream`
but each contains one realistic implementation mistake. The suite asserts the
comparator names the exact missing characters or misattributed record, rather
than merely reporting that two parsers disagree.
"""
from __future__ import annotations

from typing import BinaryIO, List, Union

from defusedxml.ElementTree import iterparse

from .model import BODY_TAG, ID_TAG, RECORD_TAG, IndexRecord

Source = Union[bytes, BinaryIO]


def parse_stream_early_finalize(source: Source) -> List[IndexRecord]:
    """Finalize a record before its closing end event.

    The record is emitted as soon as its ``id`` child closes. At that moment
    the implementation hands over a record that only carries the id, so every
    other field (including the body text that crosses child tails) is missing.
    """
    context = iterparse(source, events=("start", "end"))
    root = None
    in_record = False
    indexed: List[IndexRecord] = []
    for event, element in context:
        if event == "start":
            if root is None:
                root = element
            if element.tag == RECORD_TAG:
                in_record = True
            continue
        if element.tag == ID_TAG and in_record:
            # Bug: deliver the record while it is still open.
            indexed.append(IndexRecord(record_id=element.text or "", fields={
                ID_TAG: element.text or "",
            }))
            in_record = False
        if element.tag == RECORD_TAG and root is not None:
            root.clear()
    return indexed


def parse_stream_tail_misattribution(source: Source) -> List[IndexRecord]:
    """Shift each record's final body tail onto the previous record.

    While processing record N, its body is indexed without the tail following
    its last inline child (the end of the body). That tail is appended to the
    body of record N-1. Record N therefore loses a suffix, while record N-1
    carries text that belongs to N — a wrong-attribution the comparator must
    point at by owner record.
    """
    context = iterparse(source, events=("end",))
    root = None
    indexed: List[IndexRecord] = []
    for _event, element in context:
        if root is None:
            root = element
        if element.tag != RECORD_TAG:
            continue
        fields = {}
        stolen = ""
        for child in element:
            if child.tag == BODY_TAG:
                body_value, stolen = _body_without_final_tail(child)
                fields[BODY_TAG] = body_value
            else:
                fields[child.tag] = child.text or ""
        if indexed and stolen:
            # Bug: record N's tail is appended onto the previous record.
            previous = indexed[-1]
            previous.fields[BODY_TAG] = (
                previous.fields.get(BODY_TAG, "") + stolen
            )
        indexed.append(
            IndexRecord(record_id=fields.get(ID_TAG, ""), fields=fields)
        )
        element.clear()
        root.clear()
    return indexed


def _body_without_final_tail(body_element):
    parts = [body_element.text or ""]
    children = list(body_element)
    stolen = ""
    for position, child in enumerate(children):
        parts.append(child.text or "")
        if position == len(children) - 1:
            stolen = child.tail or ""
        else:
            parts.append(child.tail or "")
    return "".join(parts), stolen
