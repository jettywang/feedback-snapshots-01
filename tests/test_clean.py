from unittest import mock

from readme_renderer.clean import clean, publish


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


def test_publish_runs_preview_before_sanitization():
    seen = []
    result = publish(
        '<p onclick="x()">ok</p>', preview=seen.append
    )
    assert seen == ['<p onclick="x()">ok</p>']
    assert result == '<p>ok</p>'


def test_publish_preview_exception_does_not_break_page():
    def failing_preview(html: str) -> None:
        raise RuntimeError("preview sink down")

    assert publish("<p>ok</p>", preview=failing_preview) == "<p>ok</p>"


def test_publish_without_preview_matches_clean():
    assert publish("<p>ok</p>") == clean("<p>ok</p>")


def test_publish_returns_none_when_sanitization_fails():
    seen = []
    with mock.patch(
        "readme_renderer.clean.nh3.clean", side_effect=ValueError("boom")
    ):
        result = publish("<p>unfinished</p>", preview=seen.append)

    assert result is None
    # The intermediate HTML still reached diagnostics before the failure.
    assert seen == ["<p>unfinished</p>"]
