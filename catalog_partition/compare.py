"""Item-by-item comparison between delivered scope and the source oracle."""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence

from .model import Delivery

MISSING_DELIVERY = "missing_delivery"
UNEXPECTED_DELIVERY = "unexpected_delivery"
ORDER_MISMATCH = "order_mismatch"
IDENTITY_MISMATCH = "identity_mismatch"
FIELD_MISMATCH = "field_mismatch"


@dataclass(frozen=True)
class Mismatch:
    kind: str
    key: str
    detail: str
    expected: Optional[str] = None
    actual: Optional[str] = None


def compare_deliveries(
    expected: Sequence[Delivery], actual: Sequence[Delivery]
) -> List[Mismatch]:
    """Compare two delivery sequences by stable key, order and expanded fields.

    The comparison is order-sensitive and uses expanded Clark tag names for
    fields, so a prefix-only misjudgement shows up as wrong identity, missing
    or unexpected deliveries rather than a vague parser disagreement.
    """
    mismatches: List[Mismatch] = []
    expected_keys = [delivery.key for delivery in expected]
    actual_keys = [delivery.key for delivery in actual]
    expected_set = set(expected_keys)
    actual_set = set(actual_keys)

    for key in expected_keys:
        if key not in actual_set:
            mismatches.append(
                Mismatch(MISSING_DELIVERY, key, "oracle delivery was never reported")
            )
    for key in actual_keys:
        if key not in expected_set:
            mismatches.append(
                Mismatch(UNEXPECTED_DELIVERY, key, "reported delivery has no oracle counterpart")
            )

    shared_expected = [key for key in expected_keys if key in actual_set]
    shared_actual = [key for key in actual_keys if key in expected_set]
    if shared_expected != shared_actual and not mismatches:
        mismatches.append(
            Mismatch(
                ORDER_MISMATCH,
                ",".join(shared_actual),
                "delivery order differs from the source-model order",
                ",".join(expected_keys),
                ",".join(actual_keys),
            )
        )

    expected_by_key = {delivery.key: delivery for delivery in expected}
    actual_by_key: dict = {}
    for delivery in actual:
        actual_by_key.setdefault(delivery.key, delivery)

    for key, expected_delivery in expected_by_key.items():
        actual_delivery = actual_by_key.get(key)
        if actual_delivery is None:
            continue
        if (
            expected_delivery.name != actual_delivery.name
            or expected_delivery.partition_id != actual_delivery.partition_id
            or expected_delivery.entry_id != actual_delivery.entry_id
        ):
            mismatches.append(
                Mismatch(
                    IDENTITY_MISMATCH,
                    key,
                    "partition/expanded name identity differs",
                    expected_delivery.name,
                    actual_delivery.name,
                )
            )
        for tag, expected_value in expected_delivery.fields.items():
            if tag not in actual_delivery.fields:
                mismatches.append(
                    Mismatch(
                        FIELD_MISMATCH,
                        key,
                        "expanded field %s is absent from the delivery" % tag,
                        expected_value,
                        None,
                    )
                )
            elif actual_delivery.fields[tag] != expected_value:
                mismatches.append(
                    Mismatch(
                        FIELD_MISMATCH,
                        key,
                        "expanded field %s value differs" % tag,
                        expected_value,
                        actual_delivery.fields[tag],
                    )
                )
        for tag, actual_value in actual_delivery.fields.items():
            if tag not in expected_delivery.fields:
                mismatches.append(
                    Mismatch(
                        FIELD_MISMATCH,
                        key,
                        "delivery carries model-unknown expanded field %s" % tag,
                        None,
                        actual_value,
                    )
                )
    return mismatches


def format_mismatches(mismatches: Sequence[Mismatch]) -> str:
    lines: List[str] = []
    for mismatch in mismatches:
        lines.append(
            "[%s] key=%s: %s" % (mismatch.kind, mismatch.key, mismatch.detail)
        )
        if mismatch.expected is not None or mismatch.actual is not None:
            lines.append("  expected: %r" % mismatch.expected)
            lines.append("  actual:   %r" % mismatch.actual)
    return "\n".join(lines)
