import nh3

from readme_renderer.clean import clean


def test_clean_returns_none_when_backend_rejects():
    def raise_value_error(*args, **kwargs):
        raise ValueError("simulated cleaner rejection")

    original_clean = nh3.clean
    nh3.clean = raise_value_error
    try:
        assert clean("<p>Hello</p>") is None
    finally:
        nh3.clean = original_clean


def test_invalid_link():
    assert clean(
        '<a href="http://exam](ple.com">foo</a>'
    ) == '<a rel="nofollow">foo</a>'


def test_custom_tags_are_respected():
    assert clean(
        "<p>plain text</p><br><strong>bold text</strong>",
        tags={"br"},
    ) == "plain text<br>bold text"


def test_custom_attributes_are_respected():
    assert clean(
        '<img src="https://example.com/image.png" alt="image" width="100">',
        attributes={"img": {"alt"}},
    ) == '<img alt="image">'


def test_active_input_controls_are_disabled():
    # Every input is forced disabled, so nothing interactive survives even
    # though the type is preserved.
    assert clean(
        '<input type="submit">'
        '<input type="text">'
        '<input type="checkbox" checked>'
        '<input type="checkbox">'
    ) == (
        '<input type="submit" disabled="">'
        '<input type="text" disabled="">'
        '<input type="checkbox" checked="" disabled="">'
        '<input type="checkbox" disabled="">'
    )


def test_disabled_checkbox_inputs_are_preserved():
    assert clean(
        '<input type="checkbox" disabled><input type="checkbox" checked disabled>'
    ) == (
        '<input type="checkbox" disabled="">'
        '<input type="checkbox" checked="" disabled="">'
    )
