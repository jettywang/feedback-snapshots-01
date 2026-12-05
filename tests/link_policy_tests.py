# encoding=utf-8

import io
import importlib.util
import os
import re

import pytest

import mammoth
from mammoth import documents, images
from mammoth.conversion import convert_document_element_to_html
from mammoth.link_policies import resolve_link_policy

from .testing import assert_equal


def _image_converter(image):
    return {"src": "pixel.png"}


def _sample_document():
    return documents.document(children=[
        documents.hyperlink(
            href="https://rel.example.org/public-entry",
            source=documents.LINK_SOURCE_RELATIONSHIP,
            target_mode="External",
            children=[documents.Text("关系链接文字")],
        ),
        documents.hyperlink(
            href="https://field.example.org/public-entry",
            source=documents.LINK_SOURCE_FIELD,
            children=[documents.Text("字段链接文字")],
        ),
        documents.hyperlink(
            anchor="_Toc_Chapter3",
            source=documents.LINK_SOURCE_ANCHOR,
            children=[documents.Text("目录导航文字")],
        ),
        documents.hyperlink(
            href="https://image.example.org/public-figure.png",
            source=documents.LINK_SOURCE_IMAGE_CLICK,
            target_mode="External",
            children=[
                documents.image(
                    alt_text="公开许可示意图替代文字",
                    content_type="image/png",
                    open=lambda: io.BytesIO(b"png-bytes"),
                ),
            ],
        ),
    ])


def _convert(output_format, link_policy=None):
    return convert_document_element_to_html(
        _sample_document(),
        output_format=output_format,
        convert_image=images.img_element(_image_converter),
        link_policy=link_policy,
    ).value


def _unescape_markdown(value):
    return re.sub(r"\\([\\`*_{}\[\]()#+\-.!])", r"\1", value)


def test_default_policy_keeps_all_destinations_in_html():
    html = _convert("html")

    assert_equal(
        '<a href="https://rel.example.org/public-entry">关系链接文字</a>'
        '<a href="https://field.example.org/public-entry">字段链接文字</a>'
        '<a href="#_Toc_Chapter3">目录导航文字</a>'
        '<a href="https://image.example.org/public-figure.png">'
        '<img alt="公开许可示意图替代文字" src="pixel.png" />'
        "</a>",
        html,
    )


def test_all_policy_keeps_all_destinations_in_markdown():
    markdown = _unescape_markdown(_convert("markdown", "all"))

    assert "[关系链接文字](https://rel.example.org/public-entry)" in markdown
    assert "[字段链接文字](https://field.example.org/public-entry)" in markdown
    assert "[目录导航文字](#_Toc_Chapter3)" in markdown
    assert "[![公开许可示意图替代文字](pixel.png)](https://image.example.org/public-figure.png)" in markdown


def test_document_anchors_policy_collapses_off_document_destinations_in_html():
    html = _convert("html", "document_anchors")

    assert '<a href="https://rel.example.org' not in html
    assert '<a href="https://field.example.org' not in html
    assert '<a href="https://image.example.org' not in html
    assert "https://rel.example.org" not in html
    assert "https://field.example.org" not in html
    assert "https://image.example.org" not in html

    # Visible content from the collapsed links is retained.
    assert "关系链接文字" in html
    assert "字段链接文字" in html
    assert '<img alt="公开许可示意图替代文字" src="pixel.png" />' in html

    # The in-document table-of-contents navigation stays live.
    assert '<a href="#_Toc_Chapter3">目录导航文字</a>' in html


def test_document_anchors_policy_collapses_off_document_destinations_in_markdown():
    markdown = _unescape_markdown(_convert("markdown", "document_anchors"))

    assert "https://rel.example.org" not in markdown
    assert "https://field.example.org" not in markdown
    assert "https://image.example.org" not in markdown

    assert "关系链接文字" in markdown
    assert "字段链接文字" in markdown
    assert "目录导航文字" in markdown
    assert "![公开许可示意图替代文字](pixel.png)" in markdown

    assert "[目录导航文字](#_Toc_Chapter3)" in markdown


def test_callable_policy_can_judge_by_actual_link_source():
    seen_sources = []

    def policy(hyperlink):
        seen_sources.append(hyperlink.source)
        return hyperlink.source == documents.LINK_SOURCE_RELATIONSHIP

    html = _convert("html", policy)

    assert_equal(
        [
            documents.LINK_SOURCE_RELATIONSHIP,
            documents.LINK_SOURCE_FIELD,
            documents.LINK_SOURCE_ANCHOR,
            documents.LINK_SOURCE_IMAGE_CLICK,
        ],
        seen_sources,
    )
    assert '<a href="https://rel.example.org/public-entry">关系链接文字</a>' in html
    assert "字段链接文字" in html
    assert '<a href="https://field.example.org' not in html
    assert '<a href="#_Toc_Chapter3"' not in html
    assert '<img alt="公开许可示意图替代文字" src="pixel.png" />' in html


def test_policy_aliases_resolve_to_anchor_only_predicate():
    for alias in ["document", "external", "partner", "anchors", "document-only"]:
        predicate = resolve_link_policy(alias)
        anchor_link = documents.hyperlink(anchor="Toc1", children=[documents.Text("x")])
        external_link = documents.hyperlink(href="https://example.com", children=[documents.Text("x")])
        assert_equal(True, predicate(anchor_link))
        assert_equal(False, predicate(external_link))


def test_unknown_policy_string_raises_value_error():
    with pytest.raises(ValueError):
        resolve_link_policy("not-a-real-policy")


def test_non_string_policy_raises_type_error():
    with pytest.raises(TypeError):
        resolve_link_policy(123)


def test_public_conversion_entry_points_accept_link_policy():
    builder_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "samples",
        "build_report_docx.py",
    )
    if not os.path.exists(builder_path):
        pytest.skip("sample DOCX builder is not present")

    spec = importlib.util.spec_from_file_location("build_report_docx", builder_path)
    builder_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder_module)
    docx_bytes = builder_module.build_report_docx_bytes()

    internal_html = mammoth.convert_to_html(
        io.BytesIO(docx_bytes),
        link_policy="all",
    ).value
    external_html = mammoth.convert_to_html(
        io.BytesIO(docx_bytes),
        link_policy="document_anchors",
    ).value
    external_markdown = mammoth.convert_to_markdown(
        io.BytesIO(docx_bytes),
        link_policy="document_anchors",
    ).value

    assert 'href="{0}"'.format(builder_module.PUBLIC_DESTINATION) in internal_html
    assert builder_module.PUBLIC_DESTINATION not in external_html
    assert "CC0" in external_html
    assert 'alt="{0}"'.format(builder_module.ALT_TEXT) in external_html
    assert '<a href="#_Toc_Chapter3"' in external_html
    assert '<a id="_Toc_Chapter3"></a>' in external_html
    assert "![" + builder_module.ALT_TEXT.split("（")[0] in external_markdown
    assert "#_Toc_Chapter3" in _unescape_markdown(external_markdown)
