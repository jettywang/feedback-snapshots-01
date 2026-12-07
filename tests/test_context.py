"""Tests for context-bound fragment and document parsing."""

from dataclasses import FrozenInstanceError
from xml.etree import ElementTree

import pytest

import tinyhtml5
from tinyhtml5 import (
    ContainerMismatchError,
    ContextualHTMLParser,
    ParseContext,
    ParseResult,
    approve_fragment,
    parse_document,
    parse_fragment,
)
from tinyhtml5.parser import HTMLParser

FRAGMENT = "<tr><td>编辑内容</td></tr>"


def serialize(element):
    return ElementTree.tostring(element, encoding="unicode")


def local_tags(element):
    return {
        child.tag.rsplit("}", 1)[-1]
        for child in element.iter() if isinstance(child.tag, str)}


def test_sequential_alternation_on_reused_instance():
    parser = ContextualHTMLParser()

    first = parser.parse_fragment(FRAGMENT, "tbody")
    second = parser.parse_fragment(FRAGMENT, "div")
    third = parser.parse_fragment(FRAGMENT, "tbody")
    fourth = parser.parse_fragment(FRAGMENT, "div")

    assert isinstance(first, ParseResult)
    assert first.context == ParseContext(
        kind="fragment", container="tbody", scripting=False,
        namespace_html_elements=True)
    assert second.context.container == "div"

    assert serialize(first.element) == serialize(third.element)
    assert serialize(second.element) == serialize(fourth.element)
    assert serialize(first.element) != serialize(second.element)

    # Table containers keep the table structure, generic containers drop it.
    assert "tr" in local_tags(first.element)
    assert "tr" not in local_tags(second.element)
    assert "编辑内容" in serialize(second.element)


def test_fragment_structure_matches_raw_parser_for_table_containers():
    contextual = ContextualHTMLParser()
    for container in ("table", "tbody", "tr", "td", "div", "p"):
        expected = HTMLParser().parse_fragment(FRAGMENT, container=container)
        result = contextual.parse_fragment(FRAGMENT, container)
        assert serialize(result.element) == serialize(expected)
        assert result.container == container


def test_approve_fragment_accepts_matching_container():
    result = parse_fragment(FRAGMENT, "tbody")

    assert result.matches_container("tbody")
    assert approve_fragment(result, "tbody") is result.element
    assert result.check_container("tbody") is result.element


def test_approve_fragment_rejects_container_mismatch():
    result = parse_fragment(FRAGMENT, "tbody")

    assert not result.matches_container("div")
    with pytest.raises(ContainerMismatchError) as exc_info:
        approve_fragment(result, "div")
    assert exc_info.value.expected == "div"
    assert exc_info.value.actual == "tbody"

    with pytest.raises(ContainerMismatchError):
        result.check_container("table")


def test_returned_context_snapshot_is_not_updated_on_reuse():
    parser = ContextualHTMLParser()
    first = parser.parse_fragment(FRAGMENT, "tbody")
    first_context = first.context
    first_element = first.element

    parser.parse_fragment(FRAGMENT, "div")
    document = parser.parse("<html><body><p>ok</p></body></html>")

    assert first.context is first_context
    assert first.context.container == "tbody"
    assert first.element is first_element
    assert "tr" in local_tags(first.element)
    assert document.context.kind == "document"
    assert document.context.container is None


def test_context_and_result_records_are_immutable():
    result = parse_fragment(FRAGMENT, "tbody")

    with pytest.raises(FrozenInstanceError):
        result.context.container = "div"
    with pytest.raises(FrozenInstanceError):
        result.element = None


def test_document_output_contract_is_kept_separate():
    parser = ContextualHTMLParser()
    result = parser.parse(
        "<!DOCTYPE html><html><body><p>完整文档</p></body></html>")

    assert isinstance(result, ParseResult)
    assert result.context.is_fragment is False
    assert result.container is None

    # Same tree as the existing document parser, including the html element.
    expected = HTMLParser().parse(
        "<!DOCTYPE html><html><body><p>完整文档</p></body></html>")
    assert serialize(result.element) == serialize(expected)
    assert result.element.tag == expected.tag

    with pytest.raises(ValueError, match="fragment results"):
        approve_fragment(result, "body")


def test_module_level_helpers_and_keyword_arguments():
    scripting_result = parse_fragment(
        "<script></script>", "div", scripting=True)
    assert scripting_result.context.scripting is True

    plain = parse_fragment(FRAGMENT, "tbody", namespace_html_elements=False)
    assert plain.context.namespace_html_elements is False
    assert plain.element.tag == "DOCUMENT_FRAGMENT"

    document = parse_document("<html><body></body></html>")
    assert document.context.kind == "document"
    assert isinstance(document.element.tag, str)


def test_package_exports_original_parse_unchanged():
    element = tinyhtml5.parse("<html><body><p>legacy</p></body></html>")
    assert not isinstance(element, ParseResult)
    assert element.tag.endswith("html")
