# coding=utf-8

"""Build a review record from two conversions of a small annotated DOCX.

The fixture deliberately contains duplicate numbering (the same footnote id is
cited twice) and several citation positions, plus a reference whose source
note is missing. Run with::

    python recipes/evidence_review.py
"""

from __future__ import unicode_literals, print_function

from mammoth import docx, evidence
from mammoth.docx_builder import DocxBuilder, FOOTNOTE, ENDNOTE


def build_fixture():
    # Footnote "1" is cited from two positions (duplicate numbering in Word).
    # Footnote "7" is referenced but never defined -> dangling citation.
    return (
        DocxBuilder()
        .add_paragraph("Opening statement", [(FOOTNOTE, "1")])
        .add_paragraph("Later statement", [
            (FOOTNOTE, "1"), (FOOTNOTE, "2"), (ENDNOTE, "5"), (FOOTNOTE, "7"),
        ])
        .add_note(FOOTNOTE, "1", "Shared source for both citations.")
        .add_note(FOOTNOTE, "2", "A second footnote.")
        .add_note(ENDNOTE, "5", "Closing endnote.")
        .to_bytes()
    )


def main():
    fileobj = build_fixture()

    # Two independent conversion results of the same DOCX, rendered with
    # different prefixes as separate pipelines would do.
    document = docx.read(fileobj).value
    first = evidence.convert_source_document(document, "report-v1.docx", "v1-")
    second = evidence.convert_source_document(document, "report-v2.docx", "v2-")

    record = evidence.build_review_record(
        name="case-2026-12",
        converted_documents=[first, second],
        document_by_source={
            "report-v1.docx": document,
            "report-v2.docx": document,
        },
        release_states={
            # The endnote's body was not fully released; record existence only.
            ("report-v1.docx", ENDNOTE, "5"): evidence.EXISTENCE_ONLY,
        },
    )

    print("Review record:", record.name)
    print()
    for converted in record.documents:
        print("== {0} (prefix {1!r}) ==".format(
            converted.source_name, converted.id_prefix))
        for citation in converted.citations:
            print("  order {0}: {1} {2} [{3}]".format(
                citation.order,
                citation.note_type,
                citation.note_id,
                citation.existence,
            ))
        print()

    print("Original annotations:")
    for annotation in record.annotations:
        identity = annotation.identity
        print(
            "  {source} {type}#{id}: existence={existence} "
            "release={release} text={text!r}".format(
                source=identity.source_name,
                type=identity.note_type,
                id=identity.note_id,
                existence=annotation.existence,
                release=annotation.release_state,
                text=annotation.raw_text,
            )
        )
    print()

    print("Citations with no matching source entry:")
    for source_name, citation in record.missing_citations():
        print("  {0}: order {1} -> {2} {3}".format(
            source_name, citation.order, citation.note_type, citation.note_id
        ))


if __name__ == "__main__":
    main()
