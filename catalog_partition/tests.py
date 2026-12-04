"""Regression suite for unified catalog partition checks.

The suite verifies, on the SAME short catalog, that the whole-tree and
segment entries deliver identical item-by-item scope against an independent
source-model oracle.  It also covers legal prefix rebinding, equivalent
prefix spellings, delivery finality, shared-check parity, protection-settings
forwarding, node release, and the deliberately broken prefix stub.

Run with the repository configuration::

    .venv/bin/python -m pytest -q -o addopts= catalog_partition/
"""
from __future__ import annotations

import dataclasses
import io
import random
from pathlib import Path
from unittest import mock

import pytest

from defusedxml.common import EntitiesForbidden

from . import ingest as ingest_module
from .compare import (
    FIELD_MISMATCH,
    MISSING_DELIVERY,
    UNEXPECTED_DELIVERY,
    compare_deliveries,
    format_mismatches,
)
from .ingest import IngestSink, parse_stream, parse_tree, release_consumed
from .model import (
    CANONICAL_MODEL,
    EXPECTED_KEYS,
    clark,
    expected_key_sequence,
    oracle_deliveries,
)
from .policy import (
    DEFAULT_POLICY,
    NS_ALPHA,
    NS_BETA,
    NS_COMMON,
    CatalogPolicy,
    PartitionLicense,
)
from .render import (
    DEFAULT_NAMESPACES,
    DISTINCT_PREFIXES,
    RENAMED_SHARED_PREFIX,
    REBIND_SHARED_PREFIX,
    RENDER_STYLES,
    random_layout,
    render_catalog,
)
from .stubs import naive_prefix_stream

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "short_catalog.xml"
# The shipped fixture is the literal short directory; the renderer produces
# byte-identical canonical bytes and keeps the suite self-contained if a
# packaging/archive step only carries the Python modules.
FIXTURE_BYTES = (
    FIXTURE_PATH.read_bytes()
    if FIXTURE_PATH.exists()
    else render_catalog(CANONICAL_MODEL, REBIND_SHARED_PREFIX)
)
ORACLE = oracle_deliveries(CANONICAL_MODEL)


class ChunkedInput(io.BytesIO):
    """File-like source that feeds the parser in tiny fixed-size chunks."""

    def __init__(self, data: bytes, chunk_size: int = 13) -> None:
        super().__init__(data)
        self.chunk_size = chunk_size

    def read(self, size: int = -1) -> bytes:  # type: ignore[override]
        if size is None or size < 0:
            size = self.chunk_size
        return super().read(min(size, self.chunk_size))


def _assert_matches_oracle(actual) -> None:
    mismatches = compare_deliveries(ORACLE, actual)
    assert not mismatches, "\n" + format_mismatches(mismatches)


# ---------------------------------------------------------------------------
# The canonical short directory: one fixture, both entries, item by item.
# ---------------------------------------------------------------------------

def test_shipped_fixture_uses_only_plain_xml_and_rebinds_shared_prefix() -> None:
    assert b"<!DOCTYPE" not in FIXTURE_BYTES.upper()
    assert b"<!ENTITY" not in FIXTURE_BYTES
    assert b'xmlns:cat="urn:catalog:partition:alpha"' in FIXTURE_BYTES
    assert b'xmlns:cat="urn:catalog:partition:beta"' in FIXTURE_BYTES
    assert FIXTURE_BYTES.count(b'xmlns:cat=') == 2


def test_canonical_fixture_both_entries_deliver_exact_oracle_scope() -> None:
    tree_result = parse_tree(FIXTURE_BYTES)
    stream_result = parse_stream(io.BytesIO(FIXTURE_BYTES))

    assert expected_key_sequence(tree_result) == list(EXPECTED_KEYS)
    assert expected_key_sequence(stream_result) == list(EXPECTED_KEYS)
    assert tree_result == stream_result == ORACLE

    by_key = {delivery.key: delivery for delivery in tree_result}
    assert set(by_key) == set(EXPECTED_KEYS)

    # First legal same-prefix block (alpha) decides by its own license: the
    # two ``cat:entry`` items are in, the ``cat:draft`` is out.
    assert by_key["alpha:A-101"].name == clark(NS_ALPHA, "entry")
    assert by_key["alpha:A-101"].fields[clark(NS_ALPHA, "title")] == (
        "Alpha deep-groove bearing"
    )
    assert by_key["alpha:A-102"].fields[clark(NS_ALPHA, "sku")] == "AL-GSK-002"
    assert "alpha:A-103" not in by_key

    # The shared directory item elsewhere follows the common partition license.
    assert by_key["common:C-201"].name == clark(NS_COMMON, "entry")
    assert by_key["common:C-202"].name == clark(NS_COMMON, "shared")
    assert by_key["common:C-202"].fields[clark(NS_COMMON, "title")] == (
        "Shared pallet dimension sheet"
    )

    # Later block reuses prefix ``cat`` under beta's namespace; beta's own
    # license admits only ``listing``, so the same-spelled entries are denied.
    assert by_key["beta:B-302"].name == clark(NS_BETA, "listing")
    assert by_key["beta:B-302"].fields[clark(NS_BETA, "sku")] == "BE-LST-302"
    assert "beta:B-301" not in by_key
    assert "beta:B-303" not in by_key

    _assert_matches_oracle(tree_result)
    _assert_matches_oracle(stream_result)


def test_stream_chunk_boundaries_do_not_change_delivery() -> None:
    for chunk_size in (1, 7, 17, 64):
        result = parse_stream(ChunkedInput(FIXTURE_BYTES, chunk_size=chunk_size))
        assert expected_key_sequence(result) == list(EXPECTED_KEYS)
        _assert_matches_oracle(result)


def test_path_source_is_accepted_by_both_entries() -> None:
    tree_result = parse_tree(FIXTURE_PATH)
    stream_result = parse_stream(FIXTURE_PATH)
    assert expected_key_sequence(tree_result) == list(EXPECTED_KEYS)
    assert expected_key_sequence(stream_result) == list(EXPECTED_KEYS)
    assert tree_result == stream_result == ORACLE


# ---------------------------------------------------------------------------
# The shared check is based on expanded name + partition, not the prefix.
# ---------------------------------------------------------------------------

def test_policy_decisions_follow_expanded_name_and_partition() -> None:
    policy = DEFAULT_POLICY
    assert policy.authorize("alpha", clark(NS_ALPHA, "entry")).allowed is True
    assert policy.authorize("alpha", clark(NS_ALPHA, "draft")).allowed is False
    assert policy.authorize("common", clark(NS_COMMON, "entry")).allowed is True
    assert policy.authorize("common", clark(NS_COMMON, "shared")).allowed is True
    # The counterexample: identical display prefix + local spelling, different
    # legal namespace and a different partition license.
    assert policy.authorize("beta", clark(NS_BETA, "entry")).allowed is False
    assert policy.authorize("beta", clark(NS_BETA, "listing")).allowed is True
    # Expanded namespace must match the partition's licensed namespace.
    trap = policy.authorize("alpha", clark(NS_BETA, "entry"))
    assert trap.allowed is False
    assert "namespace" in trap.reason
    assert policy.authorize("unknown", clark(NS_ALPHA, "entry")).allowed is False


def test_both_entries_call_the_same_policy_check_with_identical_arguments() -> None:
    with mock.patch.object(
        DEFAULT_POLICY, "authorize", wraps=DEFAULT_POLICY.authorize
    ) as authorized:
        tree_result = parse_tree(FIXTURE_BYTES)
        tree_calls = [(call.args[0], call.args[1]) for call in authorized.call_args_list]
        authorized.reset_mock()
        stream_result = parse_stream(io.BytesIO(FIXTURE_BYTES))
        stream_calls = [(call.args[0], call.args[1]) for call in authorized.call_args_list]

    assert tree_calls == stream_calls
    assert len(tree_calls) == 8  # every catalog candidate is checked once
    assert ("alpha", clark(NS_ALPHA, "entry")) in tree_calls
    assert ("alpha", clark(NS_ALPHA, "draft")) in tree_calls
    assert ("beta", clark(NS_BETA, "entry")) in tree_calls
    assert ("beta", clark(NS_BETA, "listing")) in tree_calls
    assert tree_result == stream_result


def test_caller_policy_is_honored_identically_by_both_entries() -> None:
    permissive_beta = CatalogPolicy(
        (
            PartitionLicense("alpha", NS_ALPHA, frozenset(("entry", "draft"))),
            PartitionLicense("common", NS_COMMON, frozenset(("entry", "shared"))),
            PartitionLicense("beta", NS_BETA, frozenset(("entry", "listing"))),
        )
    )
    tree_result = parse_tree(FIXTURE_BYTES, policy=permissive_beta)
    stream_result = parse_stream(
        io.BytesIO(FIXTURE_BYTES), policy=permissive_beta
    )
    keys = expected_key_sequence(tree_result)
    assert "beta:B-301" in keys and "beta:B-303" in keys
    assert "alpha:A-103" in keys
    assert tree_result == stream_result


def test_generic_handcrafted_catalog_is_governed_by_partition_attribute() -> None:
    handcrafted = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b"<catalog>\n"
        b'  <section partition="p1" xmlns:z="urn:p1">'
        b'<z:item id="X1"><z:name>one</z:name></z:item></section>\n'
        b'  <section partition="p2" xmlns:z="urn:p2">'
        b'<z:item id="X2"><z:name>two</z:name></z:item></section>\n'
        b"</catalog>\n"
    )
    policy = CatalogPolicy(
        (
            PartitionLicense("p1", "urn:p1", frozenset(("item",))),
            PartitionLicense("p2", "urn:p2", frozenset(("other",))),
        )
    )
    tree_result = parse_tree(handcrafted, policy=policy)
    stream_result = parse_stream(io.BytesIO(handcrafted), policy=policy)
    assert expected_key_sequence(tree_result) == ["p1:X1"]
    assert expected_key_sequence(stream_result) == ["p1:X1"]
    assert tree_result[0].name == clark("urn:p1", "item")
    assert tree_result[0].fields[clark("urn:p1", "name")] == "one"


# ---------------------------------------------------------------------------
# Legal prefix variations must not change the ingestion scope.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("style", RENDER_STYLES)
@pytest.mark.parametrize("layout_seed", (0, 11, 777))
def test_every_legal_prefix_layout_matches_oracle_on_both_entries(
    style: str, layout_seed: int
) -> None:
    layout = random_layout(random.Random(layout_seed))
    document = render_catalog(CANONICAL_MODEL, style, layout)

    tree_result = parse_tree(document)
    stream_result = parse_stream(ChunkedInput(document, chunk_size=11))

    _assert_matches_oracle(tree_result)
    _assert_matches_oracle(stream_result)
    assert tree_result == stream_result
    assert expected_key_sequence(tree_result) == list(EXPECTED_KEYS)


def test_prefix_styles_are_byte_distinct_but_scope_identical() -> None:
    documents = {
        style: render_catalog(
            CANONICAL_MODEL, style, random_layout(random.Random(42))
        )
        for style in RENDER_STYLES
    }
    assert len(set(documents.values())) == len(RENDER_STYLES)

    scopes = {}
    for style, document in documents.items():
        tree_scope = expected_key_sequence(parse_tree(document))
        stream_scope = expected_key_sequence(
            parse_stream(io.BytesIO(document))
        )
        assert tree_scope == stream_scope == list(EXPECTED_KEYS)
        scopes[style] = parse_tree(document)

    baseline = scopes[REBIND_SHARED_PREFIX]
    for style in (DISTINCT_PREFIXES, DEFAULT_NAMESPACES, RENAMED_SHARED_PREFIX):
        assert scopes[style] == baseline

    # The renamed rebinding style keeps the same double declaration of the
    # reused prefix, just under a different display name.
    renamed = documents[RENAMED_SHARED_PREFIX]
    assert b'xmlns:pz="urn:catalog:partition:alpha"' in renamed
    assert b'xmlns:pz="urn:catalog:partition:beta"' in renamed
    assert b"cat:" not in renamed


# ---------------------------------------------------------------------------
# Streaming delivery timing, sink hand-off and non-retroactivity.
# ---------------------------------------------------------------------------

def test_sink_receives_frozen_snapshots_that_later_blocks_cannot_change() -> None:
    sink = IngestSink()
    stream_result = parse_stream(io.BytesIO(FIXTURE_BYTES), sink=sink)

    assert sink.records == stream_result
    assert expected_key_sequence(sink.records) == list(EXPECTED_KEYS)

    for delivery in sink.records:
        with pytest.raises(dataclasses.FrozenInstanceError):
            delivery.sequence = 999  # type: ignore[misc]

    by_key = {delivery.key: delivery for delivery in sink.records}
    # Alpha's reports were emitted before beta's rebinding block; their
    # expanded names stay bound to alpha's namespace forever.
    assert by_key["alpha:A-101"].name == clark(NS_ALPHA, "entry")
    assert by_key["alpha:A-102"].name == clark(NS_ALPHA, "entry")
    assert by_key["common:C-201"].name == clark(NS_COMMON, "entry")
    assert by_key["beta:B-302"].name == clark(NS_BETA, "listing")

    # The sink's already-reported list is exactly the whole-tree delivery.
    assert sink.records == parse_tree(FIXTURE_BYTES)


def test_stream_deliveries_carry_complete_fields_at_end_event() -> None:
    result = parse_stream(io.BytesIO(FIXTURE_BYTES))
    for delivery in result:
        assert delivery.fields, "delivery %s handed over before fields were complete" % delivery.key
        assert all(value for value in delivery.fields.values())


def test_callable_sink_receives_each_approved_item() -> None:
    received = []
    result = parse_stream(io.BytesIO(FIXTURE_BYTES), sink=received.append)
    assert received == result
    assert [delivery.key for delivery in received] == list(EXPECTED_KEYS)


# ---------------------------------------------------------------------------
# Node release after consumption (correct streaming hygiene, real checks).
# ---------------------------------------------------------------------------

def test_release_consumed_clears_and_detaches_node() -> None:
    root = parse_tree  # noqa: F841 (keep import surface explicit)
    from defusedxml.ElementTree import fromstring

    tree_root = fromstring(FIXTURE_BYTES)
    alpha_block = next(
        element for element in tree_root.iter()
        if element.get("partition") == "alpha"
    )
    entry = alpha_block[0]
    assert len(entry) > 0
    release_consumed(entry, alpha_block)
    assert len(entry) == 0
    assert entry not in list(alpha_block)


def test_stream_release_wrapper_observes_real_cleanup_for_every_candidate() -> None:
    original_release = ingest_module.release_consumed
    observed_tags = []

    def wrapped_release(entry, parent):
        assert len(entry) > 0, "release called on an empty entry"
        assert parent is not None and entry in list(parent)
        original_release(entry, parent)
        assert len(entry) == 0
        assert parent is None or entry not in list(parent)
        observed_tags.append(entry.tag)

    with mock.patch.object(
        ingest_module, "release_consumed", side_effect=wrapped_release
    ):
        result = parse_stream(io.BytesIO(FIXTURE_BYTES))

    assert expected_key_sequence(result) == list(EXPECTED_KEYS)
    assert len(observed_tags) == 8  # all candidates, admitted or denied
    assert observed_tags.count(clark(NS_ALPHA, "entry")) == 2
    assert observed_tags.count(clark(NS_BETA, "entry")) == 2
    assert observed_tags.count(clark(NS_BETA, "listing")) == 1


# ---------------------------------------------------------------------------
# Protection settings: ordinary fixtures stay ordinary, caller settings win.
# ---------------------------------------------------------------------------

ENTITY_BOMB = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<!DOCTYPE catalog [<!ENTITY boom "entered">]>'
    b'<catalog xmlns="urn:catalog:root">'
    b'<block partition="alpha" xmlns:cat="urn:catalog:partition:alpha">'
    b'<cat:entry id="E1"><cat:title>&boom;</cat:title></cat:entry>'
    b'</block></catalog>'
)


def test_defused_protection_blocks_entity_declarations_on_both_entries() -> None:
    with pytest.raises(EntitiesForbidden):
        parse_tree(ENTITY_BOMB)
    with pytest.raises(EntitiesForbidden):
        parse_stream(io.BytesIO(ENTITY_BOMB))


def test_caller_protection_kwargs_reach_the_real_defused_parser() -> None:
    import defusedxml.ElementTree as defused_etree

    recorded = []
    real_parser_cls = defused_etree.DefusedXMLParser

    class RecordingParser(real_parser_cls):
        def __init__(self, *args, **kwargs):
            recorded.append(dict(kwargs))
            super().__init__(*args, **kwargs)

    with mock.patch.object(defused_etree, "DefusedXMLParser", RecordingParser):
        parse_tree(FIXTURE_BYTES)
        parse_stream(io.BytesIO(FIXTURE_BYTES))

    assert len(recorded) == 2
    assert all(kwargs["forbid_entities"] is True for kwargs in recorded)
    assert all(kwargs["forbid_external"] is True for kwargs in recorded)
    assert all(kwargs["forbid_dtd"] is False for kwargs in recorded)

    recorded.clear()
    with mock.patch.object(defused_etree, "DefusedXMLParser", RecordingParser):
        parse_tree(
            FIXTURE_BYTES,
            forbid_dtd=True,
            forbid_entities=False,
            forbid_external=False,
        )
        parse_stream(
            io.BytesIO(FIXTURE_BYTES),
            forbid_dtd=True,
            forbid_entities=False,
            forbid_external=False,
        )

    assert len(recorded) == 2
    assert all(
        kwargs["forbid_dtd"] is True
        and kwargs["forbid_entities"] is False
        and kwargs["forbid_external"] is False
        for kwargs in recorded
    )


def test_caller_supplied_parser_instance_is_forwarded_verbatim() -> None:
    import defusedxml.ElementTree as defused_etree

    tree_parser = defused_etree.DefusedXMLParser(forbid_dtd=True)
    stream_parser = defused_etree.DefusedXMLParser(forbid_dtd=True)

    with mock.patch.object(
        ingest_module, "_defused_parse", wraps=ingest_module._defused_parse
    ) as tree_spy:
        tree_result = parse_tree(FIXTURE_BYTES, parser=tree_parser)
    assert tree_spy.call_args.kwargs["parser"] is tree_parser

    with mock.patch.object(
        ingest_module,
        "_defused_iterparse",
        wraps=ingest_module._defused_iterparse,
    ) as stream_spy:
        stream_result = parse_stream(io.BytesIO(FIXTURE_BYTES), parser=stream_parser)
    assert stream_spy.call_args.kwargs["parser"] is stream_parser

    assert tree_result == stream_result == ORACLE


# ---------------------------------------------------------------------------
# The deliberately broken prefix-only stub must be caught exactly.
# ---------------------------------------------------------------------------

def test_naive_prefix_stub_diverges_on_rebound_block_and_early_fields() -> None:
    actual = naive_prefix_stream(FIXTURE_BYTES)
    mismatches = compare_deliveries(ORACLE, actual)
    assert mismatches
    kinds = {(mismatch.kind, mismatch.key) for mismatch in mismatches}

    # Prefix-only rule reuses alpha's ``cat:entry`` permission for beta.
    assert (UNEXPECTED_DELIVERY, "beta:B-301") in kinds
    assert (UNEXPECTED_DELIVERY, "beta:B-303") in kinds
    # Beta's actually admitted ``cat:listing`` is dropped by the prefix rule.
    assert (MISSING_DELIVERY, "beta:B-302") in kinds

    by_key = {delivery.key: delivery for delivery in actual}
    assert set(by_key) == {
        "alpha:A-101",
        "alpha:A-102",
        "common:C-201",
        "common:C-202",
        "beta:B-301",
        "beta:B-303",
    }
    # Early start-event delivery leaves every field empty.
    assert by_key["alpha:A-101"].fields == {}
    assert by_key["common:C-202"].fields == {}

    report = format_mismatches(mismatches)
    assert "beta:B-301" in report
    assert "beta:B-302" in report
    assert FIELD_MISMATCH in {mismatch.kind for mismatch in mismatches}


def test_demo_entrypoint_reports_consistent_delivery(capsys) -> None:
    from . import demo

    assert demo.run_demo() == 0
    output = capsys.readouterr().out
    assert "same 5 items in the same order" in output
    assert "alpha:A-101" in output and "beta:B-302" in output
