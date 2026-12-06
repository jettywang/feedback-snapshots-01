import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

from readme_renderer import markdown, rst, txt
from readme_renderer import clean as clean_module

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).parent.parent

RST_SAMPLE = FIXTURES / "sample_docinfo.rst"
MD_SAMPLE = FIXTURES / "sample_highlight.md"
TXT_SAMPLE = FIXTURES / "sample_newlines.txt"


class NodeCollector(HTMLParser):
    """Collects start tags as (tag, attributes) pairs from an HTML fragment.

    Using the standard library parser means the assertions inspect the same
    node attributes a browser would parse from the delivered HTML, rather
    than substring matching the markup.
    """

    def __init__(self) -> None:
        super().__init__()
        self.nodes: list[tuple[str, list[tuple[str, str | None]]]] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        self.nodes.append((tag, attrs))

    def find(
        self, tag: str, **expected: str | None
    ) -> tuple[str, list[tuple[str, str | None]]]:
        expected_attrs = {
            "class" if name == "class_" else name: value
            for name, value in expected.items()
        }
        matches = [
            node
            for node in self.nodes
            if node[0] == tag
            and expected_attrs.items() <= dict(node[1]).items()
        ]
        assert matches, f"no <{tag}> node with {expected} in {self.nodes}"
        return matches[0]


def parse_nodes(html: str) -> NodeCollector:
    collector = NodeCollector()
    collector.feed(html)
    return collector


def render_library(source_format: str, source: str) -> str:
    if source_format == "rst":
        rendered = rst.render(source)
    elif source_format == "md":
        rendered = markdown.render(source)
    else:
        rendered = txt.render(source)
    assert rendered is not None
    return rendered


def render_cli(fixture: Path) -> str:
    completed = subprocess.run(
        [sys.executable, "-m", "readme_renderer", str(fixture)],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout


@pytest.mark.parametrize("delivery", ["library", "cli"])
def test_rst_docinfo_and_heading_nodes(delivery: str) -> None:
    source = RST_SAMPLE.read_text(encoding="utf-8")
    html = (
        render_cli(RST_SAMPLE)
        if delivery == "cli"
        else render_library("rst", source)
    )
    nodes = parse_nodes(html)

    # Valid rST docinfo survives as a definition list with classed terms.
    _, dl_attrs = nodes.find("dl", class_="docinfo simple")
    assert dict(dl_attrs) == {"class": "docinfo simple"}
    _, dt_attrs = nodes.find("dt", class_="project")
    assert dict(dt_attrs) == {"class": "project"}

    # The top-level heading keeps its prefixed anchor and self link.
    _, section_attrs = nodes.find("section", id="user-content-pg-query")
    assert dict(section_attrs) == {"id": "user-content-pg-query"}
    _, heading_attrs = nodes.find("h1")
    assert dict(heading_attrs) == {}
    _, link_attrs = nodes.find("a", href="#user-content-pg-query")
    assert dict(link_attrs)["rel"] == "nofollow"
    assert dict(link_attrs)["title"] == "link to this section"

    # Cloaked mailto link keeps a sanitized, browser-usable href.
    _, mail_attrs = nodes.find("a", rel="nofollow")
    assert dict(mail_attrs)["href"].startswith("mailto:lele%40example.org")


@pytest.mark.parametrize("delivery", ["library", "cli"])
def test_markdown_link_and_highlight_nodes(delivery: str) -> None:
    pytest.importorskip("comrak")
    source = MD_SAMPLE.read_text(encoding="utf-8")
    html = (
        render_cli(MD_SAMPLE)
        if delivery == "cli"
        else render_library("md", source)
    )
    nodes = parse_nodes(html)

    # External and in-page links both keep usable hrefs and nofollow.
    _, external_attrs = nodes.find("a", href="https://example.org/docs")
    assert dict(external_attrs) == {
        "href": "https://example.org/docs",
        "rel": "nofollow",
    }
    _, anchor_attrs = nodes.find("a", href="#user-content-usage")
    assert dict(anchor_attrs)["rel"] == "nofollow"

    # Pygments enhancement survives the unified page sanitizer.
    _, pre_attrs = nodes.find("pre", lang="python")
    assert dict(pre_attrs) == {"lang": "python"}
    token_spans = [
        attrs
        for tag, attrs in nodes.nodes
        if tag == "span" and dict(attrs).get("class")
    ]
    assert token_spans, "expected Pygments syntax-highlight token spans"
    assert ("class", "k") in [
        item for attrs in token_spans for item in attrs
    ]

    # Heading keeps the user-content prefixed id used by the in-page link.
    _, heading_attrs = nodes.find("h1", id="user-content-demo-library")
    assert dict(heading_attrs)["id"] == "user-content-demo-library"


@pytest.mark.parametrize("delivery", ["library", "cli"])
def test_plain_text_newline_nodes(delivery: str) -> None:
    source = TXT_SAMPLE.read_text(encoding="utf-8")
    html = (
        render_cli(TXT_SAMPLE)
        if delivery == "cli"
        else render_library("txt", source)
    )
    nodes = parse_nodes(html)

    breaks = [tag for tag, _ in nodes.nodes if tag == "br"]
    # Every source newline, including the blank line, becomes a <br>.
    assert len(breaks) == source.count("\n")

    # Angle brackets are escaped rather than parsed as a tag node.
    assert not any(tag == "tag" for tag, _ in nodes.nodes)
    assert "&lt;tag&gt;" in html


@pytest.mark.parametrize(
    ("source_format", "source"),
    [
        ("rst", RST_SAMPLE),
        ("md", MD_SAMPLE),
        ("txt", TXT_SAMPLE),
    ],
)
def test_sanitizer_failure_delivers_no_page(
    monkeypatch: pytest.MonkeyPatch,
    source_format: str,
    source: Path,
) -> None:
    if source_format == "md":
        pytest.importorskip("comrak")

    def boom(html: str, **kwargs: object) -> str:
        raise ValueError("sanitizer unavailable")

    monkeypatch.setattr(clean_module.nh3, "clean", boom)

    previews: list[str] = []
    renderer = {
        "rst": rst.render,
        "md": markdown.render,
        "txt": txt.render,
    }[source_format]
    rendered = renderer(
        source.read_text(encoding="utf-8"), preview=previews.append
    )

    # The unfinished page must never be delivered...
    assert rendered is None
    # ...but the intermediate preview was still captured for diagnostics.
    assert previews and previews[0]
    assert "sanitizer" not in previews[0]


@pytest.mark.parametrize(
    ("source_format", "source"),
    [
        ("rst", RST_SAMPLE),
        ("md", MD_SAMPLE),
        ("txt", TXT_SAMPLE),
    ],
)
def test_diagnostic_callback_failure_keeps_page(
    source_format: str, source: Path
) -> None:
    if source_format == "md":
        pytest.importorskip("comrak")

    raw = source.read_text(encoding="utf-8")
    renderer = {
        "rst": rst.render,
        "md": markdown.render,
        "txt": txt.render,
    }[source_format]

    def failing_preview(html: str) -> None:
        raise RuntimeError("diagnostic sink broken")

    assert renderer(raw, preview=failing_preview) == renderer(raw)


def test_preview_receives_unsanitized_intermediate_html() -> None:
    previews: list[str] = []
    rendered = markdown.render(
        '<p onclick="steal()">raw html</p>',
        preview=previews.append,
    )
    assert rendered is not None
    # The diagnostic view shows the converter output before sanitization...
    assert previews == ['<p onclick="steal()">raw html</p>\n']
    # ...while the delivered page has the dangerous attribute removed.
    assert "onclick" not in rendered
    assert rendered == "<p>raw html</p>\n"


def test_txt_preview_escapes_before_handoff() -> None:
    previews: list[str] = []
    rendered = txt.render("a < b\n", preview=previews.append)
    assert previews == ["a &lt; b<br>"]
    assert rendered == "a &lt; b<br>"
