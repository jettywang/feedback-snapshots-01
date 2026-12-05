# coding=utf-8

"""Tiny in-memory DOCX builder used to build evidence fixtures.

Only the parts mammoth needs are emitted: a main document with paragraph text
and footnote/endnote references, plus the matching footnotes/endnotes parts.
This keeps fixtures self-contained without pulling in a third-party DOCX
library.
"""

from __future__ import unicode_literals

import io
import zipfile

_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
_OFFICE_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

FOOTNOTE = "footnote"
ENDNOTE = "endnote"


class DocxBuilder(object):
    def __init__(self):
        self._paragraphs = []
        self._footnotes = []
        self._endnotes = []

    def add_paragraph(self, text, references=()):
        """Add a paragraph. ``references`` are (note_type, note_id) tuples."""
        self._paragraphs.append(
            "<w:p><w:r>{0}</w:r>{1}</w:p>".format(
                _text_xml(text),
                "".join(_note_reference_run(note_type, note_id)
                        for note_type, note_id in references),
            )
        )
        return self

    def add_note(self, note_type, note_id, text):
        note = (note_id, text)
        if note_type == FOOTNOTE:
            self._footnotes.append(note)
        else:
            self._endnotes.append(note)
        return self

    def to_bytes(self):
        fileobj = io.BytesIO()
        with zipfile.ZipFile(fileobj, "w", zipfile.ZIP_DEFLATED) as zip_file:
            for name, contents in self._parts().items():
                zip_file.writestr(name, contents)
        fileobj.seek(0)
        return fileobj

    def _parts(self):
        parts = {
            "[Content_Types].xml": self._content_types(),
            "_rels/.rels": _ROOT_RELS,
            "word/document.xml": self._document_xml(),
            "word/_rels/document.xml.rels": self._document_rels(),
        }
        if self._footnotes:
            parts["word/footnotes.xml"] = self._notes_xml(
                FOOTNOTE, self._footnotes
            )
        if self._endnotes:
            parts["word/endnotes.xml"] = self._notes_xml(
                ENDNOTE, self._endnotes
            )
        return parts

    def _content_types(self):
        overrides = [
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.'
            'wordprocessingml.document.main+xml"/>',
        ]
        if self._footnotes:
            overrides.append(_note_content_type("footnotes"))
        if self._endnotes:
            overrides.append(_note_content_type("endnotes"))
        return (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/'
            'content-types">'
            '<Default Extension="rels" ContentType="application/vnd.'
            'openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            + "".join(overrides) +
            "</Types>"
        )

    def _document_xml(self):
        return (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="{ns}"><w:body>{body}</w:body></w:document>'
        ).format(ns=_W_NS, body="".join(self._paragraphs))

    def _document_rels(self):
        relationships = []
        if self._footnotes:
            relationships.append(_relationship("rId1", "footnotes"))
        if self._endnotes:
            relationships.append(_relationship(
                "rId2" if self._footnotes else "rId1", "endnotes"
            ))
        return (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="{ns}">{rels}</Relationships>'
        ).format(ns=_REL_NS, rels="".join(relationships))

    def _notes_xml(self, note_type, notes):
        note_elements = "".join(
            '<w:{type} w:id="{id}"><w:p><w:r>{text}</w:r></w:p></w:{type}>'.format(
                type=note_type,
                id=note_id,
                text=_text_xml(text),
            )
            for note_id, text in notes
        )
        return (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:{root} xmlns:w="{ns}">{notes}</w:{root}>'
        ).format(root=note_type + "s", ns=_W_NS, notes=note_elements)


_ROOT_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="{ns}">'
    '<Relationship Id="rId1" Type="{office}/officeDocument" '
    'Target="word/document.xml"/>'
    '</Relationships>'
).format(ns=_REL_NS, office=_OFFICE_REL)


def _relationship(rel_id, name):
    return (
        '<Relationship Id="{id}" Type="{office}/{name}" '
        'Target="{name}.xml"/>'
    ).format(id=rel_id, office=_OFFICE_REL, name=name)


def _note_content_type(name):
    return (
        '<Override PartName="/word/{name}.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.'
        'wordprocessingml.{name}+xml"/>'
    ).format(name=name)


def _text_xml(text):
    return '<w:t xml:space="preserve">{0}</w:t>'.format(
        text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    )


def _note_reference_run(note_type, note_id):
    return (
        '<w:r><w:{type}Reference w:id="{id}"/></w:r>'
    ).format(type=note_type, id=note_id)
