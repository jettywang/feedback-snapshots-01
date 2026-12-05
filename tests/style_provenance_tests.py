import io

import mammoth
from mammoth import documents

from .testing import assert_equal, generate_test_path


def test_embedded_map_wins_and_the_word_label_sets_the_level():
    result = _convert()
    note = result.audit.paragraphs[0]
    assert_equal("embedded", note.mapping_source)
    assert_equal(0, note.mapping_priority)
    assert_equal("p", note.node_type)
    assert_equal("internal", note.level)
    assert_equal("Internal Note", note.label)
    assert_equal("style-name", note.label_evidence)
    assert_equal(False, note.fallback)


def test_site_map_outranks_the_embedded_map_but_does_not_change_the_level():
    result = _convert(style_map="p[style-name='Internal Note'] => div.internal-note\n")
    note = result.audit.paragraphs[0]
    assert_equal("custom", note.mapping_source)
    assert_equal(0, note.mapping_priority)
    assert_equal("div", note.node_type)
    assert_equal("internal", note.level)


def test_disabled_site_mapping_is_recorded_and_falls_through_to_embedded():
    result = _convert(
        style_map="p[style-name='Internal Note'] => div.internal-note\n",
        disabled_style_mappings=["p[style-name='Internal Note'] => div.internal-note"],
    )
    note = result.audit.paragraphs[0]
    disabled = [c for c in note.mapping_candidates if c.source == "custom"][0]
    assert_equal(False, disabled.enabled)
    assert_equal(0, disabled.priority)
    assert_equal(False, disabled.matched)
    assert_equal("embedded", note.mapping_source)
    assert_equal("p", note.node_type)
    assert_equal("internal", note.level)


def test_candidate_map_miss_is_recorded_and_the_embedded_rule_wins():
    result = _convert(style_map="p[style-name='Internal Note 2'] => div.internal-note\n")
    note = result.audit.paragraphs[0]
    missed = [c for c in note.mapping_candidates if c.source == "custom"][0]
    assert_equal(False, missed.matched)
    assert_equal("did not match", missed.reason)
    assert_equal("embedded", note.mapping_source)
    assert_equal("p", note.node_type)


def test_unstyled_paragraph_uses_the_named_builtin_fallback():
    result = _convert()
    paragraph = result.audit.paragraphs[1]
    assert_equal("fallback", paragraph.mapping_source)
    assert_equal(True, paragraph.fallback)
    assert_equal(None, paragraph.matched_mapping)
    assert_equal(None, paragraph.mapping_priority)
    assert_equal("p => p:fresh (built-in default; no style-map rule matched)", paragraph.fallback_mapping)
    assert_equal("none", paragraph.style_resolution)
    assert_equal("unclassified", paragraph.level)


def test_same_html_shape_can_have_different_levels():
    result = _convert()
    note, unstyled, normal, short = result.audit.paragraphs
    assert_equal(["<p>", "<p>", "<p>", "<p>"], [
        "<" + paragraph.node_type + ">" for paragraph in (note, unstyled, normal, short)
    ])
    assert_equal(["internal", "unclassified", "unclassified", "unclassified"], [
        paragraph.level for paragraph in (note, unstyled, normal, short)
    ])
    assert_equal(["embedded", "fallback", "default", "fallback"], [
        paragraph.mapping_source for paragraph in (note, unstyled, normal, short)
    ])


def test_audit_reports_the_enabled_option_sources():
    result = _convert(include_embedded_style_map=False)
    assert_equal({
        "include_default_style_map": True,
        "include_embedded_style_map": False,
        "disabled_style_mappings": [],
    }, result.audit.options)


def test_include_default_style_map_false_still_names_the_fallback():
    result = _convert(include_default_style_map=False, include_embedded_style_map=False)
    paragraph = result.audit.paragraphs[0]
    assert_equal("fallback", paragraph.mapping_source)
    assert_equal("internal", paragraph.level)


def test_mapping_audit_keeps_original_priorities_when_entries_are_disabled():
    result = _convert(
        style_map="p[style-name='Internal Note'] => div.internal-note\n",
        disabled_style_mappings=["p[style-name='Internal Note'] => div.internal-note"],
    )
    mappings = result.audit.mappings
    assert_equal(["custom", "embedded"], [entry.source for entry in mappings[:2]])
    assert_equal([0, 1], [entry.priority for entry in mappings[:2]])
    assert_equal([False, True], [entry.enabled for entry in mappings[:2]])


def _convert(**kwargs):
    with open(generate_test_path("classification.docx"), "rb") as fileobj:
        return mammoth.convert_to_html(fileobj, **kwargs)


def test_audit_keeps_the_warnings_raised_during_conversion():
    result = _convert()
    assert_equal(1, len(result.audit.warnings))
    assert_equal("Unrecognised paragraph style: Short Note (Style ID: ShortNote)",
                 result.audit.warnings[0].message)


def test_html_path_distinguishes_otherwise_identical_paragraphs():
    result = _convert(
        style_map="p[style-name='Internal Note'] => p.internal-note\n",
    )
    note, unstyled, normal, short = result.audit.paragraphs
    assert_equal(
        ["p.internal-note", "p", "p", "p"],
        [paragraph.html_path for paragraph in (note, unstyled, normal, short)],
    )


def test_style_id_only_is_classified_from_the_id_and_reported():
    document = documents.document([
        documents.paragraph(
            [documents.run([documents.text("Missing style")])],
            style_id="InternalNote",
            style_name=None,
        ),
    ])
    result = mammoth.conversion.convert_document_element_to_html(document)
    paragraph = result.audit.paragraphs[0]
    assert_equal("style-id-only", paragraph.style_resolution)
    assert_equal("internal", paragraph.level)
    assert_equal("style-id", paragraph.label_evidence)
