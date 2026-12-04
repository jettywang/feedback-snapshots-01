import io
import random
from unittest import mock

import pytest

from defusedxml import EntitiesForbidden

from .compare import (
    MISSING_FIELD,
    MISATTRIBUTION,
    compare_index,
    format_mismatches,
)
from .ingest import parse_stream, parse_tree
from .model import (
    ALPHA_CODE,
    ALPHA_NOTE,
    BETA_CODE,
    BETA_NOTE,
    BODY_TAG,
    ID_TAG,
    NS_ALPHA,
    NS_BETA,
    expected_index,
    generate_corpus,
)
from .render import DEFAULT_NS, PREFIXED, RENDER_STYLES, random_layout, render_document
from .stubs import parse_stream_early_finalize, parse_stream_tail_misattribution

SEEDS = (20261205, 424242, 7, 987654321, 13)
CORPUS_SIZE = 6


def _document(seed, style, layout_seed=None):
    records = generate_corpus(seed, CORPUS_SIZE)
    layout_rng = random.Random(seed if layout_seed is None else layout_seed)
    return records, render_document(records, style, random_layout(layout_rng))


def _assert_matches_oracle(expected, actual):
    mismatches = compare_index(expected, actual)
    assert not mismatches, "\n" + format_mismatches(mismatches)


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("style", RENDER_STYLES)
def test_both_entries_match_model_oracle(seed, style):
    records, document = _document(seed, style)
    oracle = expected_index(records)

    tree_result = parse_tree(io.BytesIO(document))
    stream_result = parse_stream(io.BytesIO(document))

    _assert_matches_oracle(oracle, tree_result)
    _assert_matches_oracle(oracle, stream_result)


@pytest.mark.parametrize("seed", SEEDS)
def test_prefixed_and_default_ns_are_equivalent(seed):
    records = generate_corpus(seed, CORPUS_SIZE)
    layout = random_layout(random.Random(seed))
    prefixed = render_document(records, PREFIXED, layout)
    default_ns = render_document(records, DEFAULT_NS, layout)

    assert prefixed != default_ns
    assert parse_stream(io.BytesIO(prefixed)) == parse_stream(io.BytesIO(default_ns))
    assert parse_tree(io.BytesIO(prefixed)) == parse_tree(io.BytesIO(default_ns))


@pytest.mark.parametrize("seed", SEEDS)
def test_same_local_name_fields_kept_distinct(seed):
    records, document = _document(seed, DEFAULT_NS)
    result = {item.record_id: item.fields for item in parse_tree(io.BytesIO(document))}

    for record in records:
        fields = result[record.record_id]
        assert ALPHA_CODE != BETA_CODE
        assert ALPHA_NOTE != BETA_NOTE
        assert fields[ALPHA_CODE] == record.alpha_code
        assert fields[BETA_CODE] == record.beta_code
        assert fields[ALPHA_NOTE] == record.alpha_note
        assert fields[BETA_NOTE] == record.beta_note
        assert not any(key.startswith("code") or key.startswith("note") for key in fields)


@pytest.mark.parametrize("seed", SEEDS)
def test_layout_whitespace_varies_but_contract_is_stable(seed):
    records = generate_corpus(seed, CORPUS_SIZE)
    oracle = expected_index(records)
    baseline = parse_stream(
        io.BytesIO(render_document(records, PREFIXED, random_layout(random.Random(seed))))
    )

    for layout_seed in (seed + 1, seed + 2, seed + 100):
        layout = random_layout(random.Random(layout_seed))
        document = render_document(records, DEFAULT_NS, layout)
        assert parse_tree(io.BytesIO(document)) == baseline
        assert parse_stream(io.BytesIO(document)) == oracle


@pytest.mark.parametrize("seed", SEEDS)
def test_business_whitespace_and_child_tails_are_preserved(seed):
    records = generate_corpus(seed, CORPUS_SIZE)
    document = render_document(
        records, PREFIXED, random_layout(random.Random(seed + 11))
    )
    result = {item.record_id: item.fields for item in parse_stream(io.BytesIO(document))}

    for record in records:
        body = result[record.record_id][BODY_TAG]
        expected_body = record.body_text()
        assert body == expected_body
        assert body.startswith(" ")
        assert body.endswith(" ")
        assert "  " in body or "\t" in "".join(
            value for value in result[record.record_id].values()
        )
        for node in record.body:
            assert node.tail in body


def test_stream_entry_clears_consumed_nodes():
    from . import ingest

    records, document = _document(SEEDS[0], PREFIXED)
    with mock.patch.object(
        ingest, "release_element", wraps=ingest.release_element
    ) as released:
        parse_stream(io.BytesIO(document))

    released_tags = [call.args[0].tag for call in released.call_args_list]
    assert released_tags == ["{%s}record" % NS_ALPHA] * len(records)


def test_entries_reject_entity_expansion():
    malicious = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE docs [<!ENTITY boom "boom">'
        b'<!ENTITY boom2 "&boom;&boom;&boom;&boom;">]>'
        b'<docs xmlns="%s"><record><id>&boom2;</id></record></docs>'
        % NS_ALPHA.encode("ascii")
    )
    with pytest.raises(EntitiesForbidden):
        parse_tree(io.BytesIO(malicious))
    with pytest.raises(EntitiesForbidden):
        parse_stream(io.BytesIO(malicious))


def test_early_finalize_stub_is_flagged_with_missing_fields():
    records, document = _document(SEEDS[0], DEFAULT_NS)
    oracle = expected_index(records)
    actual = parse_stream_early_finalize(io.BytesIO(document))

    mismatches = compare_index(oracle, actual)
    assert mismatches
    field_mismatches = [m for m in mismatches if m.kind == MISSING_FIELD]
    missing_tags = {m.field for m in field_mismatches}
    assert {ALPHA_CODE, BETA_CODE, ALPHA_NOTE, BETA_NOTE, BODY_TAG} <= missing_tags

    affected_records = {m.record_id for m in field_mismatches}
    assert {record.record_id for record in records} == affected_records

    report = format_mismatches(mismatches)
    assert records[0].record_id in report
    assert BODY_TAG in report
    first_body = next(
        m for m in field_mismatches
        if m.record_id == records[0].record_id and m.field == BODY_TAG
    )
    assert first_body.expected == records[0].body_text()


def test_tail_misattribution_stub_is_flagged_with_owner_record():
    records, document = _document(SEEDS[1], PREFIXED)
    oracle = expected_index(records)
    actual = parse_stream_tail_misattribution(io.BytesIO(document))

    mismatches = compare_index(oracle, actual)
    assert mismatches
    body_mismatches = [m for m in mismatches if m.field == BODY_TAG]
    assert body_mismatches
    assert all(m.kind == MISATTRIBUTION for m in body_mismatches)

    report = format_mismatches(mismatches)
    assert BODY_TAG in report
    # Records R002+ lose their final tail; the first record hosts foreign text.
    lost_fragment = records[1].body[-1].tail.strip()
    assert lost_fragment in report
    owners = {m.record_id for m in body_mismatches}
    assert records[1].record_id in owners
    assert records[0].record_id in report
    assert "assigned to record" in report


def test_oracle_does_not_adopt_parser_output():
    records = generate_corpus(SEEDS[0], CORPUS_SIZE)
    oracle = expected_index(records)
    assert [item.record_id for item in oracle] == [r.record_id for r in records]
    first = oracle[0].fields
    assert first[ID_TAG] == records[0].record_id
    assert first[ALPHA_CODE] == records[0].alpha_code
    assert first[BETA_CODE] == records[0].beta_code
    assert first[BODY_TAG] == records[0].body_text()
    assert NS_ALPHA in BODY_TAG and NS_BETA in BETA_CODE
