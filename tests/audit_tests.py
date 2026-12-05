from mammoth import audit
from mammoth.styles import StyleMapEntry
from mammoth.styles.parser import read_style_mapping
from .testing import assert_equal


def test_internal_note_style_name_is_internal():
    classification = audit.classify_style("InternalNote", "Internal Note")
    assert_equal("internal", classification.level)
    assert_equal("Internal Note", classification.label)
    assert_equal("style-name", classification.label_evidence)


def test_internal_note_can_be_read_from_style_id_when_name_is_missing():
    classification = audit.classify_style("InternalNote", None)
    assert_equal("internal", classification.level)
    assert_equal("InternalNote", classification.label)
    assert_equal("style-id", classification.label_evidence)


def test_chinese_internal_note_style_name_is_internal():
    classification = audit.classify_style("InternalNote", "内部备注")
    assert_equal("internal", classification.level)


def test_unknown_style_label_is_unclassified():
    classification = audit.classify_style("Wibble", "Wibble")
    assert_equal("unclassified", classification.level)
    assert_equal("style-name", classification.label_evidence)
    assert "confirm manually" in classification.level_evidence


def test_missing_style_label_is_unclassified():
    classification = audit.classify_style(None, None)
    assert_equal("unclassified", classification.level)
    assert_equal(None, classification.label_evidence)


def test_empty_html_path_has_no_node_type():
    assert_equal(None, audit.node_type_of(_path("")))
    assert_equal("", audit.describe_html_path(_path("")))


def test_ignored_html_path_has_no_node_type():
    assert_equal(None, audit.node_type_of(_path("!")))
    assert_equal("!", audit.describe_html_path(_path("!")))


def test_node_type_is_the_last_tag_in_the_path():
    path = _path("div.note > p")
    assert_equal("p", audit.node_type_of(path))
    assert_equal("div.note > p", audit.describe_html_path(path))


def _path(text):
    return read_style_mapping("p => {0}".format(text)).value.html_path
