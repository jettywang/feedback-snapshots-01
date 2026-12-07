"""Forensic evidence collected across a batch of parsed documents."""

import dataclasses

import pytest

from tinyhtml5 import Diagnostic, DocumentEvidence, HTMLParser

# A document whose meta element appears after the 1024-byte prescan window:
# the first encoding guess is corrected mid-parse, forcing a re-read.
REPARSE_DOCUMENT = (
    b"<!--" + b"a" * 1030 + b"--><meta charset='utf-8'><p>caf\xc3\xa9</p>")


def test_evidence_is_separate_from_legacy_errors():
    parser = HTMLParser()
    parser.parse("<p><image></p>")

    # The legacy debugging list keeps its plain-tuple contract.
    assert parser.errors
    assert all(isinstance(error, tuple) for error in parser.errors)

    # Evidence is a separate, document-scoped collection.
    assert len(parser.evidence) == 1
    evidence = parser.evidence[0]
    assert isinstance(evidence, DocumentEvidence)
    assert all(isinstance(item, Diagnostic) for item in evidence.diagnostics)


def test_two_documents_keep_their_own_diagnostics():
    parser = HTMLParser()
    tree_one = parser.parse("<p><image></p>", source="doc-1")
    tree_two = parser.parse("<div><span>x", source="doc-2")

    assert [item.source for item in parser.evidence] == ["doc-1", "doc-2"]

    first, second = parser.evidence
    assert first.tree is tree_one
    assert second.tree is tree_two

    first_codes = [item.error for item in first]
    assert "unexpected-start-tag-treated-as" in first_codes
    alert = next(item for item in first
                 if item.error == "unexpected-start-tag-treated-as")
    assert alert.datavars == {"originalName": "image", "newName": "img"}
    # Positions are 1-based line / 0-based column tuples.
    line, column = alert.position
    assert line == 1
    assert column >= 0

    # The second document only carries its own diagnostics.
    assert all(item not in first.diagnostics for item in second.diagnostics)


def test_structured_alert_kept_but_stream_diagnostics_filtered():
    parser = HTMLParser()
    parser.parse("<p><image></p>\x01")
    evidence = parser.evidence[0]
    codes = [item.error for item in evidence]

    assert "unexpected-start-tag-treated-as" in codes
    # The invalid code point is a low-level stream diagnostic, not reviewable.
    assert "invalid-codepoint" not in codes
    # It is still available on the legacy errors list for debugging.
    assert "invalid-codepoint" in [error[1] for error in parser.errors]


def test_reparse_only_marks_the_adopted_tree():
    parser = HTMLParser()
    tree = parser.parse(REPARSE_DOCUMENT, source="reparse-doc")
    evidence = parser.evidence[0]

    assert parser.encoding == "utf-8"
    assert evidence.attempts == 2
    assert evidence.encoding == "utf-8"
    assert evidence.encoding_confidence == "certain"
    assert evidence.tree is tree
    # Surviving diagnostics all belong to the adopted re-read.
    assert all(item.encoding == "utf-8" for item in evidence.diagnostics)


def test_normal_parse_records_a_single_attempt():
    parser = HTMLParser()
    parser.parse("<p>hello</p>")
    evidence = parser.evidence[0]
    assert evidence.attempts == 1


def test_event_identities_are_stable_and_unique_across_reuse():
    parser = HTMLParser()
    parser.parse("<p><image></p>", source="doc-1")
    parser.parse(REPARSE_DOCUMENT, source="doc-2")

    sequences = [
        item.sequence
        for evidence in parser.evidence
        for item in evidence.diagnostics]
    assert sequences == sorted(set(sequences))


def test_collected_evidence_survives_later_input_mutation():
    parser = HTMLParser()
    payload = {"markup": "<p><image></p>"}
    parser.parse(payload["markup"], source=payload)
    snapshot = parser.evidence[-1]
    captured_source = snapshot.source

    payload["markup"] = "tampered"
    payload["extra"] = 1

    assert captured_source == {"markup": "<p><image></p>"}
    assert snapshot.source == {"markup": "<p><image></p>"}
    assert "extra" not in snapshot.source


def test_diagnostics_are_immutable_snapshots():
    parser = HTMLParser()
    parser.parse("<p><image></p>")
    diagnostic = parser.evidence[0].diagnostics[0]

    with pytest.raises(dataclasses.FrozenInstanceError):
        diagnostic.error = "tampered"
    with pytest.raises(TypeError):
        diagnostic.variables["new"] = 1

    with pytest.raises(dataclasses.FrozenInstanceError):
        parser.evidence[0].diagnostics = ()


def test_default_source_is_the_batch_index():
    parser = HTMLParser()
    parser.parse("<p>")
    parser.parse("<p>")
    assert [item.source for item in parser.evidence] == [0, 1]


def test_fragment_parsing_is_evidenced_too():
    parser = HTMLParser()
    fragment = parser.parse_fragment("<p><image></p>", source="frag")
    evidence = parser.evidence[0]
    assert evidence.source == "frag"
    assert evidence.tree is fragment
    assert "unexpected-start-tag-treated-as" in [
        item.error for item in evidence]
