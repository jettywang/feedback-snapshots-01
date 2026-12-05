# coding=utf-8

from __future__ import unicode_literals

from mammoth import documents, evidence
from mammoth.docx_builder import DocxBuilder, FOOTNOTE, ENDNOTE
from mammoth import docx as docx_reader

from .testing import assert_equal


def test_notes_reports_membership_and_iterates_source_notes():
    note = documents.note("footnote", "1", [])
    notes = documents.notes([note])

    assert_equal(True, notes.has_note("footnote", "1"))
    assert_equal(False, notes.has_note("footnote", "2"))
    assert_equal(False, notes.has_note("endnote", "1"))
    assert_equal([note], list(notes))


def _note_paragraph(text):
    return [documents.paragraph([documents.run([documents.text(text)])])]


def _document_with_references(note_specs, reference_ids, dangling_ids=()):
    """note_specs: dict note_id -> note body text for footnotes."""
    references = [
        documents.note_reference(FOOTNOTE, note_id)
        for note_id in reference_ids
    ]
    body = [documents.paragraph([documents.run(references)])]
    notes = [
        documents.note(FOOTNOTE, note_id, _note_paragraph(text))
        for note_id, text in note_specs.items()
        if note_id not in dangling_ids
    ]
    return documents.document(body, notes=documents.notes(notes))


def test_citations_record_type_identity_and_order_including_duplicates():
    document = _document_with_references(
        {"1": "shared", "2": "other"},
        reference_ids=["1", "1", "2"],
    )

    converted = evidence.convert_source_document(
        document, "report.docx", id_prefix="p-"
    )

    assert_equal([
        evidence.Citation(FOOTNOTE, "1", 1, evidence.FOUND),
        evidence.Citation(FOOTNOTE, "1", 2, evidence.FOUND),
        evidence.Citation(FOOTNOTE, "2", 3, evidence.FOUND),
    ], converted.citations)
    assert_equal("p-", converted.id_prefix)
    assert_equal(2, len(converted.find_citations(FOOTNOTE, "1")))


def test_changing_render_prefix_does_not_change_citation_identity():
    document = _document_with_references(
        {"1": "shared"}, reference_ids=["1"]
    )

    first = evidence.convert_source_document(document, "report.docx", id_prefix="a-")
    second = first.rerender("b-")

    assert_equal(True, "a-footnote-1" in first.html)
    assert_equal(True, "b-footnote-1" in second.html)
    assert_equal(first.citations, second.citations)
    assert_equal(first.source_name, second.source_name)


def test_review_record_preserves_original_identity_type_and_text():
    document = _document_with_references(
        {"1": "source footnote body"}, reference_ids=["1"]
    )
    converted = evidence.convert_source_document(
        document, "report.docx", id_prefix="p-"
    )

    record = evidence.build_review_record(
        "case-1", [converted], {"report.docx": document}
    )

    annotation = record.find_annotation("report.docx", FOOTNOTE, "1")
    assert_equal(
        evidence.NoteIdentity("report.docx", FOOTNOTE, "1"),
        annotation.identity,
    )
    assert_equal(evidence.FOUND, annotation.existence)
    assert_equal("source footnote body", annotation.raw_text)
    assert_equal(evidence.PENDING, annotation.release_state)


def test_rerendering_record_keeps_retained_identities():
    document = _document_with_references({"1": "body"}, ["1"])
    converted = evidence.convert_source_document(document, "report.docx", "p-")
    record = evidence.build_review_record(
        "case-1", [converted], {"report.docx": document}
    )

    rerendered = record.rerender("new-")

    assert_equal(
        record.annotations[0].identity,
        rerendered.annotations[0].identity,
    )
    assert_equal(True, "new-footnote-1" in rerendered.documents[0].html)


def test_annotation_without_full_release_can_record_existence_only():
    document = _document_with_references({"1": "body"}, ["1"])
    converted = evidence.convert_source_document(document, "report.docx", "p-")
    record = evidence.build_review_record(
        "case-1", [converted], {"report.docx": document},
        release_states={("report.docx", FOOTNOTE, "1"): evidence.EXISTENCE_ONLY},
    )

    annotation = record.find_annotation("report.docx", FOOTNOTE, "1")
    assert_equal(evidence.EXISTENCE_ONLY, annotation.release_state)
    assert_equal(
        evidence.PUBLISHED,
        annotation.with_release_state(evidence.PUBLISHED).release_state,
    )
    assert_equal(
        [annotation], record.annotations_with_release_state(evidence.EXISTENCE_ONLY)
    )


def test_withheld_note_unknown_to_document_is_recorded_as_missing():
    document = _document_with_references({"1": "body"}, ["1"])
    converted = evidence.convert_source_document(document, "report.docx", "p-")
    record = evidence.build_review_record(
        "case-1", [converted], {"report.docx": document},
        release_states={("report.docx", ENDNOTE, "9"): evidence.EXISTENCE_ONLY},
    )

    annotation = record.find_annotation("report.docx", ENDNOTE, "9")
    assert_equal(evidence.MISSING, annotation.existence)
    assert_equal(None, annotation.raw_text)
    assert_equal(evidence.EXISTENCE_ONLY, annotation.release_state)


def test_dangling_reference_is_reported_and_does_not_break_conversion():
    document = _document_with_references(
        {"1": "body"}, reference_ids=["1", "7"], dangling_ids=("7",)
    )

    converted = evidence.convert_source_document(
        document, "report.docx", id_prefix="p-"
    )

    assert_equal(evidence.MISSING, converted.citations[1].existence)
    assert_equal(
        [("report.docx", evidence.Citation(FOOTNOTE, "7", 2, evidence.MISSING))],
        evidence.build_review_record(
            "case-1", [converted], {"report.docx": document}
        ).missing_citations(),
    )
    assert_equal(True, "footnote-1" in converted.html)
    assert_equal(False, "footnote-7" in converted.html)
    assert_equal("warning", converted.messages[0].type)


def test_two_conversions_share_original_annotation_with_same_note_id():
    # Both conversions reuse footnote id "1" (duplicate numbering across files),
    # while the first cites it from two positions.
    first_doc = _document_with_references(
        {"1": "shared source", "2": "second"}, ["1", "1", "2"]
    )
    second_doc = _document_with_references({"1": "shared source"}, ["1"])

    first = evidence.convert_source_document(first_doc, "v1.docx", "v1-")
    second = evidence.convert_source_document(second_doc, "v2.docx", "v2-")
    record = evidence.build_review_record(
        "case-9", [first, second],
        {"v1.docx": first_doc, "v2.docx": second_doc},
    )

    v1_note = record.find_annotation("v1.docx", FOOTNOTE, "1")
    v2_note = record.find_annotation("v2.docx", FOOTNOTE, "1")
    assert_equal("shared source", v1_note.raw_text)
    assert_equal("shared source", v2_note.raw_text)
    assert_equal(2, len(first.find_citations(FOOTNOTE, "1")))
    assert_equal(1, len(second.find_citations(FOOTNOTE, "1")))
    # Same note id, distinct retained identities because the source differs.
    assert_equal(True, v1_note.identity != v2_note.identity)


def test_docx_builder_fixture_round_trips_through_mammoth():
    fileobj = (
        DocxBuilder()
        .add_paragraph("Opening", [(FOOTNOTE, "1")])
        .add_paragraph("Again", [(FOOTNOTE, "1"), (ENDNOTE, "5")])
        .add_note(FOOTNOTE, "1", "shared source note")
        .add_note(ENDNOTE, "5", "closing endnote")
        .to_bytes()
    )

    document = docx_reader.read(fileobj).value

    converted = evidence.convert_source_document(
        document, "fixture.docx", id_prefix="fx-"
    )
    assert_equal([
        evidence.Citation(FOOTNOTE, "1", 1, evidence.FOUND),
        evidence.Citation(FOOTNOTE, "1", 2, evidence.FOUND),
        evidence.Citation(ENDNOTE, "5", 3, evidence.FOUND),
    ], converted.citations)
    assert_equal(True, "fx-endnote-5" in converted.html)
