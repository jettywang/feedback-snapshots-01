from tinycss2 import parse_stylesheet, serialize
from tinycss2.audit import (
    CrossCheck,
    DeclarationRecord,
    PathEntry,
    audit_stylesheet,
    group_identical_declarations,
    is_preview_at_rule,
    strip_comments,
    verify_round_trip,
    verify_without_comments,
)

STYLESHEET = """
/* banner comment */
.card {
    color: red;            /* approved base copy */
    width: 100%;
}
@media preview {
    .card {
        color: red;        /* preview-only copy */
    }
}
@media screen and (min-width: 400px) {
    .card {
        color: blue;
    }
}
"""


def _records(css=STYLESHEET):
    return audit_stylesheet(css)


def _by_name(records, name, value=None):
    return [
        record for record in records
        if record.lower_name == name and (value is None or record.value == value)]


def test_is_preview_at_rule_detects_media_preview():
    nodes = parse_stylesheet(STYLESHEET, skip_whitespace=True)
    style_rule, media_preview, media_screen = (
        node for node in nodes if node.type != 'comment')
    assert style_rule.type == 'qualified-rule'
    assert is_preview_at_rule(media_preview) is True
    assert is_preview_at_rule(media_screen) is False
    assert is_preview_at_rule(style_rule) is False


def test_non_media_at_rule_is_not_preview():
    rules = parse_stylesheet(
        '@supports (color: red) { .a { color: red } }',
        skip_whitespace=True)
    assert is_preview_at_rule(rules[0]) is False


def test_preview_detection_inside_function_and_blocks():
    rules = parse_stylesheet(
        '@media (feature: preview) { .a { color: red } }',
        skip_whitespace=True)
    assert is_preview_at_rule(rules[0]) is True


def test_records_cover_every_declaration_in_source_order():
    records = _records()
    assert [record.name for record in records] == [
        'color', 'width', 'color', 'color']
    assert all(isinstance(record, DeclarationRecord) for record in records)


def test_same_declaration_gets_distinct_paths_and_approval_states():
    red_records = _by_name(_records(), 'color', 'red')
    assert len(red_records) == 2

    approved, preview = red_records
    assert approved.approved is True
    assert [entry.kind for entry in approved.path] == ['qualified-rule']
    assert approved.path[0].selector == '.card'

    assert preview.approved is False
    assert [entry.kind for entry in preview.path] == [
        'at-rule', 'qualified-rule']
    assert preview.path[0].at_keyword == 'media'
    assert preview.path[0].prelude == 'preview'
    assert preview.path[1].selector == '.card'


def test_non_preview_media_keeps_descendants_approved():
    blue, = _by_name(_records(), 'color', 'blue')
    assert blue.approved is True
    assert blue.path[0].prelude == 'screen and (min-width: 400px)'


def test_inherited_context_is_preserved():
    records = _records()
    # Top-level style rule: the selector is the inheritance context.
    assert records[0].inherited_from == ('.card',)
    # Declaration under @media: normal selector context is still reported.
    preview_red = _by_name(records, 'color', 'red')[1]
    assert preview_red.inherited_from == ('.card',)


def test_nested_qualified_rules_extend_path_and_inheritance():
    css = """
    .outer {
        color: black;
        .inner {
            color: black;
        }
    }
    """
    records = _records(css)
    outer, inner = records
    assert outer.path_text == '.outer'
    assert inner.path_text == '.outer > .inner'
    assert inner.inherited_from == ('.outer', '.inner')
    assert inner.approved is True


def test_preview_state_propagates_through_nested_media():
    css = """
    @media preview {
        @supports (color: red) {
            .a { color: red }
        }
    }
    """
    record, = _records(css)
    assert record.approved is False
    assert [entry.at_keyword for entry in record.path] == [
        'media', 'supports', None]


def test_important_flag_and_value_are_recorded():
    records = _records('.a { color: red !important; width: 10px }')
    color, width = records
    assert color.important is True
    assert color.value == 'red'
    assert width.important is False
    assert width.value == '10px'


def test_group_identical_declarations_only_returns_duplicates():
    groups = group_identical_declarations(_records())
    assert len(groups) == 1
    (name, value, important), members = groups[0]
    assert (name, value, important) == ('color', 'red', False)
    assert [member.approved for member in members] == [True, False]


def test_grouping_separates_different_values_and_importance():
    css = '.a { color: red; color: red !important; width: 1px }'
    groups = group_identical_declarations(_records(css))
    assert groups == []


def test_path_entry_equality_and_label():
    qualified = PathEntry('qualified-rule', selector='.a')
    at_rule = PathEntry('at-rule', at_keyword='media', prelude='preview')
    assert qualified == PathEntry('qualified-rule', selector='.a')
    assert qualified != at_rule
    assert qualified.label == '.a'
    assert at_rule.label == '@media preview'


def test_round_trip_matches_paths_and_positions():
    css = STYLESHEET
    records = _records(css)
    check = verify_round_trip(records, css)
    assert isinstance(check, CrossCheck)
    assert check.all_matched is True
    assert check.unmatched == []
    assert check.paths_consistent is True
    assert check.positions_consistent is True
    for original, reparsed in check.matches:
        assert original.key == reparsed.key
        assert original.path == reparsed.path


def test_round_trip_detects_moved_declaration():
    css = '.a { color: red }'
    records = _records(css)
    changed = '.a { color: blue }'
    check = verify_round_trip(records, changed)
    assert check.all_matched is False
    assert len(check.unmatched) == 1
    assert check.paths_consistent is False


def test_strip_comments_removes_comments_everywhere():
    stripped = strip_comments(STYLESHEET)
    assert '/*' not in stripped and '*/' not in stripped
    # Rules and declarations survive unchanged.
    assert 'color: red' in stripped
    assert '@media preview' in stripped


def test_without_comments_paths_remain_traceable():
    css = STYLESHEET
    records = _records(css)
    check = verify_without_comments(records, css)
    assert check.all_matched is True
    assert check.paths_consistent is True
    for original, reparsed in check.matches:
        assert original.approved == reparsed.approved
        assert original.inherited_from == reparsed.inherited_from


def test_full_line_comments_are_removed_but_paths_still_resolve():
    css = "/* one */\n/* two */\n.a {\n/* three */\ncolor: red;\n}\n"
    records = _records(css)
    assert strip_comments(css).count('/*') == 0
    check = verify_without_comments(records, css)
    assert check.all_matched is True
    assert check.paths_consistent is True
    # Matching relies on block ancestry, not on the removed comments.
    assert check.matches[0][0].path == check.matches[0][1].path
    assert check.matches[0][1].path_text == '.a'


def test_audit_accepts_preparsed_rules():
    rules = parse_stylesheet(STYLESHEET, skip_whitespace=True)
    from_string = _records(STYLESHEET)
    from_nodes = audit_stylesheet(rules)
    assert [r.path_text for r in from_nodes] == [
        r.path_text for r in from_string]


def test_empty_stylesheet_yields_no_records():
    assert audit_stylesheet('/* only a comment */') == []


def test_serialization_round_trip_keeps_audit_stable():
    rules = parse_stylesheet(STYLESHEET)
    reparsed = audit_stylesheet(serialize(rules))
    assert [r.key for r in reparsed] == [r.key for r in _records()]
    assert [r.path_text for r in reparsed] == [
        r.path_text for r in _records()]
