# coding=utf-8

"""Evidence records tying converted DOCX output back to the original notes.

A review record groups several conversion results -- for instance the same
document exported by two different pipelines -- together with the footnotes
and endnotes found in the originating DOCX files. Investigators can follow any
citation in the rendered output back to the note it points at, and decide
which part of that note was actually published.

The original identity of an annotation (its source file, note type and note
id) is captured independently of the rendering. The ``id_prefix`` only changes
the generated HTML anchors, so changing it never rewrites the retained
identity. Annotations that have not been fully released can still be recorded
so reviewers know they exist, even when their body is withheld.
"""

from __future__ import unicode_literals

import cobble

from . import documents, results
from .conversion import convert_document_element_to_html
from .raw_text import extract_raw_text_from_element


# Existence of the source annotation.
FOUND = "found"
MISSING = "missing"

# Release state chosen by the reviewer. PENDING is used until a decision is made.
PENDING = "pending"
EXISTENCE_ONLY = "existence-only"
PUBLISHED = "published"


@cobble.data
class NoteIdentity(object):
    """Stable identity of an annotation, independent of rendering."""
    source_name = cobble.field()
    note_type = cobble.field()
    note_id = cobble.field()


@cobble.data
class AnnotationEvidence(object):
    """A source annotation and the decision recorded about it."""
    identity = cobble.field()
    note_type = cobble.field()
    note_id = cobble.field()
    raw_text = cobble.field()
    existence = cobble.field()
    release_state = cobble.field()

    def with_release_state(self, release_state):
        return cobble.copy(self, release_state=release_state)


@cobble.data
class Citation(object):
    """One place where an annotation is cited inside a converted document."""
    note_type = cobble.field()
    note_id = cobble.field()
    order = cobble.field()
    existence = cobble.field()


class ConvertedDocument(object):
    """The conversion result for one DOCX, with citations in document order."""

    def __init__(self, source_name, id_prefix, html, citations, messages,
            document):
        self.source_name = source_name
        self.id_prefix = id_prefix
        self.html = html
        self.citations = citations
        self.messages = messages
        # Retained for re-rendering; not part of the comparable evidence.
        self._document = document

    def find_citations(self, note_type, note_id):
        return [
            citation
            for citation in self.citations
            if citation.note_type == note_type and citation.note_id == note_id
        ]

    def rerender(self, id_prefix, **kwargs):
        """Render again with a different prefix, keeping citation evidence."""
        return convert_source_document(
            self._document,
            source_name=self.source_name,
            id_prefix=id_prefix,
            **kwargs
        )


@cobble.data
class ReviewRecord(object):
    """A bundle of converted documents plus the annotations they draw on."""
    name = cobble.field()
    documents = cobble.field()
    annotations = cobble.field()

    def find_annotation(self, source_name, note_type, note_id):
        for annotation in self.annotations:
            identity = annotation.identity
            if (
                identity.source_name == source_name
                and identity.note_type == note_type
                and identity.note_id == note_id
            ):
                return annotation
        return None

    def missing_citations(self):
        return [
            (converted.source_name, citation)
            for converted in self.documents
            for citation in converted.citations
            if citation.existence == MISSING
        ]

    def annotations_with_release_state(self, release_state):
        return [
            annotation
            for annotation in self.annotations
            if annotation.release_state == release_state
        ]

    def rerender(self, id_prefix, **kwargs):
        """Re-render every document with a new prefix; identity is unchanged."""
        return cobble.copy(self, documents=[
            document.rerender(id_prefix, **kwargs)
            for document in self.documents
        ])


def convert_source_document(document, source_name, id_prefix=None, **kwargs):
    """Convert one parsed document and record its citations in document order."""
    if id_prefix is None:
        id_prefix = ""

    citations = _collect_citations(document)
    renderable = _strip_dangling_references(document)
    result = convert_document_element_to_html(
        renderable, id_prefix=id_prefix, **kwargs
    )
    if any(citation.existence == MISSING for citation in citations):
        result.messages.append(results.warning(
            "Skipped note references whose source note could not be found"
        ))

    return ConvertedDocument(
        source_name=source_name,
        id_prefix=id_prefix,
        html=result.value,
        citations=citations,
        messages=list(result.messages),
        document=document,
    )


def build_review_record(name, converted_documents, document_by_source,
        release_states=None):
    """Assemble a review record from converted documents and their sources.

    ``converted_documents`` are the results of :func:`convert_source_document`.
    ``document_by_source`` maps each source name to the parsed
    :class:`mammoth.documents.Document` so that the original notes are
    preserved. ``release_states`` optionally maps a
    ``(source_name, note_type, note_id)`` key to a release state; annotations
    without an entry stay :data:`PENDING`. A key whose note is absent from the
    parsed document is still recorded as a :data:`MISSING` annotation, allowing
    withheld or otherwise unavailable notes to be logged as existing.
    """
    if release_states is None:
        release_states = {}

    annotations = _collect_annotations(
        converted_documents, document_by_source, release_states
    )

    return ReviewRecord(
        name=name,
        documents=list(converted_documents),
        annotations=annotations,
    )


def _collect_citations(document):
    citations = []

    def visit(element):
        if isinstance(element, documents.NoteReference):
            citations.append(Citation(
                note_type=element.note_type,
                note_id=element.note_id,
                order=len(citations) + 1,
                existence=(
                    FOUND
                    if document.notes.has_note(element.note_type, element.note_id)
                    else MISSING
                ),
            ))
        for child in getattr(element, "children", []):
            visit(child)

    visit(document)
    return citations


def _strip_dangling_references(document):
    missing = set(
        (citation.note_type, citation.note_id)
        for citation in _collect_citations(document)
        if citation.existence == MISSING
    )
    if not missing:
        return document

    def sanitise(element):
        if isinstance(element, documents.HasChildren):
            children = [
                sanitise(child)
                for child in element.children
                if not (
                    isinstance(child, documents.NoteReference)
                    and (child.note_type, child.note_id) in missing
                )
            ]
            return cobble.copy(element, children=children)
        return element

    return sanitise(document)


def _collect_annotations(converted_documents, document_by_source, release_states):
    keys = set()
    for converted in converted_documents:
        for citation in converted.citations:
            keys.add((
                converted.source_name,
                citation.note_type,
                citation.note_id,
            ))
    for key in release_states:
        keys.add(key)

    annotations = []
    for source_name, note_type, note_id in sorted(keys):
        document = document_by_source.get(source_name)
        identity = NoteIdentity(
            source_name=source_name,
            note_type=note_type,
            note_id=note_id,
        )
        if document is not None and document.notes.has_note(note_type, note_id):
            note = document.notes.find_note(note_type, note_id)
            raw_text = extract_raw_text_from_element(
                documents.document(list(note.body))
            ).strip()
            existence = FOUND
        else:
            raw_text = None
            existence = MISSING

        annotations.append(AnnotationEvidence(
            identity=identity,
            note_type=note_type,
            note_id=note_id,
            raw_text=raw_text,
            existence=existence,
            release_state=release_states.get(
                (source_name, note_type, note_id), PENDING
            ),
        ))
    return annotations
