"""Runnable demonstration: same short catalog through both entries.

Usage from the repository root (or the verification clone root)::

    python -m catalog_partition.demo

It loads ``catalog_partition/fixtures/short_catalog.xml``, runs the whole-tree
and segment entries against the shared policy, prints the item-by-item real
deliveries, and exits non-zero if the two paths or the source-model oracle
disagree.  It also runs the deliberately broken prefix stub to show the exact
divergence the unified check prevents.
"""
from __future__ import annotations

from pathlib import Path
from typing import List

from .compare import compare_deliveries, format_mismatches
from .ingest import IngestSink, parse_stream, parse_tree
from .model import CANONICAL_MODEL, EXPECTED_KEYS, oracle_deliveries
from .render import REBIND_SHARED_PREFIX, render_catalog
from .stubs import naive_prefix_stream

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "short_catalog.xml"


def load_fixture_bytes() -> bytes:
    if FIXTURE_PATH.exists():
        return FIXTURE_PATH.read_bytes()
    return render_catalog(CANONICAL_MODEL, REBIND_SHARED_PREFIX)


def _print_delivery_line(index: int, delivery) -> None:
    fields = ", ".join(
        "%s=%r" % (tag.split("}", 1)[-1], value)
        for tag, value in sorted(delivery.fields.items())
    )
    print(
        "  %2d. key=%-12s name=%-45s id=%-6s %s"
        % (
            delivery.sequence,
            delivery.key,
            delivery.name,
            delivery.entry_id,
            "{" + fields + "}",
        )
    )


def run_demo() -> int:
    document = load_fixture_bytes()
    print("Short catalog fixture: %s (%d bytes)" % (FIXTURE_PATH.name, len(document)))

    tree_deliveries = parse_tree(document)
    sink = IngestSink()
    stream_deliveries = parse_stream(document, sink=sink)
    oracle = oracle_deliveries(CANONICAL_MODEL)

    print("\n[whole-tree entry] %d delivered items:" % len(tree_deliveries))
    for delivery in tree_deliveries:
        _print_delivery_line(delivery.sequence, delivery)

    print("\n[segment entry + ingestion sink] %d reported items:" % len(sink.records))
    for delivery in sink.records:
        _print_delivery_line(delivery.sequence, delivery)

    print("\n[source-model oracle] expected keys: %s" % ", ".join(EXPECTED_KEYS))

    problems: List[str] = []
    if [d.key for d in tree_deliveries] != list(EXPECTED_KEYS):
        problems.append("tree delivery keys != EXPECTED_KEYS")
    if [d.key for d in stream_deliveries] != list(EXPECTED_KEYS):
        problems.append("stream delivery keys != EXPECTED_KEYS")
    if tree_deliveries != stream_deliveries:
        problems.append("tree and stream deliveries differ")
    tree_mismatches = compare_deliveries(oracle, tree_deliveries)
    stream_mismatches = compare_deliveries(oracle, stream_deliveries)
    if tree_mismatches:
        problems.append("tree vs oracle:\n" + format_mismatches(tree_mismatches))
    if stream_mismatches:
        problems.append("stream vs oracle:\n" + format_mismatches(stream_mismatches))

    stub_records = naive_prefix_stream(document)
    stub_mismatches = compare_deliveries(oracle, stub_records)
    print(
        "\n[naive prefix-only early stub] %d reports; %d oracle mismatches "
        "(expected to diverge)" % (len(stub_records), len(stub_mismatches))
    )
    for mismatch in stub_mismatches:
        print("  - [%s] %s: %s" % (mismatch.kind, mismatch.key, mismatch.detail))

    if problems:
        print("\nDEMO FAILED:")
        for problem in problems:
            print("  * " + problem)
        return 1

    print(
        "\nOK: whole-tree and segment entries deliver the same %d items in the "
        "same order; every item matches the expanded-name + partition oracle."
        % len(oracle)
    )
    return 0


def main() -> None:
    raise SystemExit(run_demo())


if __name__ == "__main__":
    main()
