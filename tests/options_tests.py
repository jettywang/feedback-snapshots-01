from mammoth.options import read_options, _default_style_map, disable_style_mappings
from mammoth.styles.parser import read_style_mapping
from .testing import assert_equal


def _default_entries():
    return [entry._replace(priority=None) for entry in _default_style_map]


def _entries(results):
    return [entry._replace(priority=None) for entry in results]


def test_default_style_map_is_used_if_style_map_is_not_set():
    assert_equal(_default_entries(), _entries(read_options({}).value["style_map"]))


def test_custom_style_mappings_are_prepended_to_default_style_mappings():
    style_map = read_options({
        "style_map": "p.SectionTitle => h2"
    }).value["style_map"]
    assert_equal(read_style_mapping("p.SectionTitle => h2").value, style_map[0].style)
    assert_equal(_default_entries(), _entries(style_map[1:]))


def test_default_style_mappings_are_ignored_if_include_default_style_map_is_false():
    style_map = read_options({
        "style_map": "p.SectionTitle => h2",
        "include_default_style_map": False
    }).value["style_map"]
    assert_equal([read_style_mapping("p.SectionTitle => h2").value], [entry.style for entry in style_map])


def test_lines_starting_with_hash_in_custom_style_map_are_ignored():
    style_map = read_options({
        "style_map": "#p.SectionTitle => h3\np.SectionTitle => h2",
        "include_default_style_map": False
    }).value["style_map"]
    assert_equal([read_style_mapping("p.SectionTitle => h2").value], [entry.style for entry in style_map])


def test_mappings_are_tracked_with_their_source():
    style_map = read_options({
        "style_map": "p.SectionTitle => h2",
        "embedded_style_map": "p.Body => p",
        "include_default_style_map": False,
    }).value["style_map"]
    assert_equal(["custom", "embedded"], [entry.source for entry in style_map])


def test_mapping_priority_is_the_position_in_the_combined_map():
    style_map = read_options({
        "style_map": "p.SectionTitle => h2",
    }).value["style_map"]
    assert_equal(list(range(len(style_map))), [entry.priority for entry in style_map])


def test_disabling_a_mapping_keeps_its_record_and_priority():
    style_map = read_options({
        "style_map": "p.SectionTitle => h2\np.Body => p",
        "include_default_style_map": False,
    }).value["style_map"]
    disabled = disable_style_mappings(style_map, text="p.Body => p")
    assert_equal([True, False], [entry.enabled for entry in disabled])
    assert_equal([0, 1], [entry.priority for entry in disabled])
    assert_equal("p.Body => p", disabled[1].text)


def test_a_mapping_can_be_disabled_by_its_exact_text():
    style_map = read_options({
        "style_map": "p[style-name='Internal Note'] => p\n",
        "embedded_style_map": "p[style-name='Internal Note'] => div.note\n",
        "include_default_style_map": False,
        "disabled_style_mappings": ["p[style-name='Internal Note'] => div.note"],
    }).value["style_map"]
    assert_equal([True, False], [entry.enabled for entry in style_map])
    assert_equal(["custom", "embedded"], [entry.source for entry in style_map])
