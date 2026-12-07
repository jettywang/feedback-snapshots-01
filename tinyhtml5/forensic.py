"""Optional forensic output linking tree attributes back to the source.

When forensic mode is enabled (see :class:`tinyhtml5.HTMLParser`), the
parser keeps, for every attribute adopted into the tree, the range of the
raw value in the original document. This allows an investigator who
selected an attribute in the rebuilt preview to check the exact spelling
(quote style, entities, case) and value that were actually used in the
archived source, even when two attributes read the same after decoding or
when table fixup moved the element carrying them.

"""

import codecs
from pathlib import Path

# Queryable limitations attached to forensic records.
LIMIT_ARCHIVE_NOT_REREADABLE = "archive-not-rereadable"
LIMIT_ORIGINAL_BYTES_UNDETERMINED = "original-bytes-undetermined"
LIMIT_NEWLINE_NORMALIZED = "newline-normalized"
LIMIT_NO_VALUE_SPAN = "no-value-span"

_BOMS = {
    "utf-8": codecs.BOM_UTF8,
    "utf-16le": codecs.BOM_UTF16_LE,
    "utf-16be": codecs.BOM_UTF16_BE,
    "utf-32le": codecs.BOM_UTF32_LE,
    "utf-32be": codecs.BOM_UTF32_BE,
}


def _decode(data, encoding_name):
    bom = _BOMS.get(encoding_name)
    if bom and data.startswith(bom):
        data = data[len(bom):]
    return data.decode(encoding_name, "replace")


def read_archive(source, encoding_name):
    """Re-read the archived source as normalized text.

    Return a ``(text, limitations)`` pair. ``text`` is the source as seen by
    the tokenizer (decoded with ``encoding_name``, newlines normalized), or
    ``None`` when the exact source characters cannot be re-read; in that
    case ``limitations`` explains why.

    """
    limitations = []
    if isinstance(source, bytes):
        data = source
    elif isinstance(source, Path):
        try:
            data = source.read_text()
        except OSError:
            return None, (LIMIT_ARCHIVE_NOT_REREADABLE,)
    elif isinstance(source, str):
        # Mirror HTMLInputStream: a short string naming an existing file is
        # a filename, anything else is the document itself.
        if len(source) < 200 and Path(source).is_file():
            try:
                data = Path(source).read_text()
            except OSError:
                return None, (LIMIT_ARCHIVE_NOT_REREADABLE,)
        else:
            data = source
    elif hasattr(source, "read"):
        if not (hasattr(source, "seekable") and source.seekable()):
            return None, (LIMIT_ARCHIVE_NOT_REREADABLE,)
        try:
            source.seek(0)
            data = source.read()
        except (OSError, ValueError):
            return None, (LIMIT_ARCHIVE_NOT_REREADABLE,)
    else:
        return None, (LIMIT_ARCHIVE_NOT_REREADABLE,)

    if isinstance(data, str):
        # The document was already decoded: the exact original bytes are
        # not determined by the archive.
        text = data
        limitations.append(LIMIT_ORIGINAL_BYTES_UNDETERMINED)
    else:
        try:
            text = _decode(data, encoding_name)
        except LookupError:
            return None, (LIMIT_ARCHIVE_NOT_REREADABLE,)

    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized != text:
        # Spans refer to the newline-normalized character stream.
        limitations.append(LIMIT_NEWLINE_NORMALIZED)
    return normalized, tuple(limitations)


class AttributeRecord:
    """Link between an adopted attribute and its raw value in the source.

    Attributes:

    - ``element``: the ElementTree element carrying the attribute.
    - ``name``: the attribute name as stored in the tree.
    - ``value``: the decoded attribute value as stored in the tree.
    - ``span``: ``(start, end)`` character offsets of the raw value in the
      normalized source stream, including the surrounding quotes for quoted
      values, or ``None`` when the attribute has no value in the source.
    - ``position``: ``(line, column)`` of ``start`` (1-based line, 0-based
      column), or ``None`` when the archive cannot be re-read.
    - ``raw``: the raw source text of ``span`` re-read from the archive, or
      ``None`` when the archive cannot be re-read.
    - ``verifiable``: whether the archive could be re-read at ``span``.
    - ``limitations``: tuple of limitation markers applying to this record.

    """

    def __init__(self, element, name, value, span, position, raw,
                 verifiable, limitations):
        self.element = element
        self.name = name
        self.value = value
        self.span = span
        self.position = position
        self.raw = raw
        self.verifiable = verifiable
        self.limitations = limitations

    def __repr__(self):
        return (
            f"AttributeRecord({self.element.tag!r}, {self.name!r}, "
            f"value={self.value!r}, span={self.span!r}, raw={self.raw!r}, "
            f"verifiable={self.verifiable!r})")

    def as_dict(self):
        """Return the record as a plain dictionary."""
        return {
            "element": self.element.tag,
            "name": self.name,
            "value": self.value,
            "span": self.span,
            "position": self.position,
            "raw": self.raw,
            "verifiable": self.verifiable,
            "limitations": self.limitations,
        }


class ForensicReport:
    """Collection of forensic records for one parsed document."""

    def __init__(self, records):
        self.records = tuple(records)

    def __iter__(self):
        return iter(self.records)

    def __len__(self):
        return len(self.records)

    def for_element(self, element):
        """Return the records of the attributes of the given element."""
        return [record for record in self.records if record.element is element]
