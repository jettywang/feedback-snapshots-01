from io import BytesIO
from pathlib import Path

import pytest

import tinyhtml5
from tinyhtml5 import HTMLParser
from tinyhtml5.forensic import (
    LIMIT_ARCHIVE_NOT_REREADABLE,
    LIMIT_ORIGINAL_BYTES_UNDETERMINED,
)

SAMPLE_PATH = Path(__file__).parent / "forensic" / "sample.html"
SAMPLE_TEXT = SAMPLE_PATH.read_text()
XHTML = "{http://www.w3.org/1999/xhtml}"

# Raw spellings of the three identical displayed values, in document order:
# named entity in double quotes, literal character in single quotes, and
# numeric entity in double quotes.
EXPECTED_RAW = ('"caf&eacute;"', "'café'", '"caf&#233;"')


def parse_sample(source=None):
    parser = HTMLParser(forensic=True)
    tree = parser.parse(SAMPLE_TEXT if source is None else source)
    return parser, tree


def body_children(tree):
    return list(tree.find(f".//{XHTML}body"))


def dfns(tree):
    return tree.findall(f".//{XHTML}dfn")


def local_name(element):
    return element.tag.rsplit("}", 1)[-1]


def test_tree_structure_after_table_fixup():
    _, tree = parse_sample()
    children = body_children(tree)
    assert [local_name(child) for child in children] == ["p", "p", "dfn", "table"]
    # The annotation written inside the table was moved before it by the
    # parser's table fixup, right after the second paragraph.
    assert children[2].text == "gamma"
    # The other two annotations stayed inside their paragraphs.
    assert children[0].find(f"{XHTML}dfn").text == "alpha"
    assert children[1].find(f"{XHTML}dfn").text == "beta"


def test_decoded_values_are_identical():
    _, tree = parse_sample()
    assert [dfn.get("title") for dfn in dfns(tree)] == ["café"] * 3


def test_records_link_attributes_to_source_ranges():
    parser, tree = parse_sample()
    report = parser.forensic_report()
    for dfn, expected_raw in zip(dfns(tree), EXPECTED_RAW):
        (record,) = report.for_element(dfn)
        assert record.name == "title"
        assert record.value == "café"
        # The raw range re-read from the archive shows the actual spelling.
        assert record.raw == expected_raw
        start, end = record.span
        assert SAMPLE_TEXT[start:end] == expected_raw
        assert record.verifiable


def test_record_positions_point_into_source():
    parser, tree = parse_sample()
    report = parser.forensic_report()
    for dfn, expected_raw in zip(dfns(tree), EXPECTED_RAW):
        (record,) = report.for_element(dfn)
        start, end = record.span
        assert start == SAMPLE_TEXT.index(expected_raw)
        assert end == start + len(expected_raw)
        line, column = record.position
        assert line == SAMPLE_TEXT.count("\n", 0, start) + 1
        assert column == start - (SAMPLE_TEXT.rfind("\n", 0, start) + 1)
    # The annotations are written on lines 3, 4 and 6 of the sample.
    lines = [report.for_element(dfn)[0].position[0] for dfn in dfns(tree)]
    assert lines == [3, 4, 6]


def test_moved_annotation_keeps_source_link():
    parser, tree = parse_sample()
    report = parser.forensic_report()
    moved = body_children(tree)[2]
    assert local_name(moved) == "dfn"
    (record,) = report.for_element(moved)
    assert record.value == moved.get("title") == "café"
    assert record.raw == '"caf&#233;"'
    assert record.verifiable


def test_str_source_marks_original_bytes_undetermined():
    parser, tree = parse_sample()
    report = parser.forensic_report()
    for record in report:
        assert record.verifiable
        assert LIMIT_ORIGINAL_BYTES_UNDETERMINED in record.limitations


def test_bytes_source_is_fully_verifiable():
    parser, tree = parse_sample(SAMPLE_PATH.read_bytes())
    report = parser.forensic_report()
    records = [report.for_element(dfn)[0] for dfn in dfns(tree)]
    assert [record.raw for record in records] == list(EXPECTED_RAW)
    for record in records:
        assert record.verifiable
        assert record.limitations == ()


def test_path_source_is_rereadable():
    parser, tree = parse_sample(SAMPLE_PATH)
    report = parser.forensic_report()
    (record,) = report.for_element(dfns(tree)[0])
    assert record.verifiable
    assert record.raw == '"caf&eacute;"'


class NonSeekableBytesIO(BytesIO):
    def seekable(self):
        return False


def test_non_rereadable_source_keeps_queryable_limitation():
    source = NonSeekableBytesIO(SAMPLE_PATH.read_bytes())
    parser, tree = parse_sample(source)
    report = parser.forensic_report()
    for dfn in dfns(tree):
        (record,) = report.for_element(dfn)
        assert not record.verifiable
        assert record.raw is None
        assert record.position is None
        assert LIMIT_ARCHIVE_NOT_REREADABLE in record.limitations
        # The offsets in the character stream remain available.
        assert record.span is not None


def test_duplicate_attribute_links_adopted_spelling():
    parser = HTMLParser(forensic=True)
    source = '<p title="caf&eacute;" title=\'café\'>x</p>'
    tree = parser.parse(source)
    (record,) = parser.forensic_report().for_element(tree.find(f".//{XHTML}p"))
    # The first occurrence is adopted, and the record points at its range.
    assert record.value == "café"
    assert record.raw == '"caf&eacute;"'
    start, end = record.span
    assert source[start:end] == '"caf&eacute;"'


def test_parse_tree_api_unchanged_by_default():
    tree = tinyhtml5.parse(SAMPLE_TEXT)
    assert [dfn.get("title") for dfn in dfns(tree)] == ["café"] * 3
    parser = HTMLParser()
    parser.parse(SAMPLE_TEXT)
    with pytest.raises(RuntimeError, match="forensic mode is not enabled"):
        parser.forensic_report()
