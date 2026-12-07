"""Regression tests for scripting-disabled fallback content.

A safe preview generator parses with scripting disabled and hands the body
tree to its renderer.  The notice text can appear as:

* parser-visible body nodes (the real notice),
* literal text in ``<head>`` (raw text inside ``<noframes>`` or the inert
  ``<noscript>`` itself), which must not count as visible,
* nodes moved out of a ``<table>`` by foster parenting.

The helpers mimic preview and index consumers: they look for real nodes,
keep track of parents, and ignore text nobody can render.
"""

import pytest

from tinyhtml5.parser import HTMLParser

NOTICE = "Preview unavailable without scripts."
HEAD_ONLY = "/only-head"
BODY_HREF = "/body-fallback"
TABLE_HREF = "/table-fostered"
FRAGMENT_HREF = "/fragment-notice"

SHORT_DOCUMENT = f"""<html>
<head>
<link rel="alternate" href="{HEAD_ONLY}">
<noscript><noframes data-decoy="hidden">{NOTICE} {BODY_HREF}</noframes></noscript>
</head>
<body>
<noscript><p>{NOTICE} <a href="{BODY_HREF}">details</a></p></noscript>
<table><noscript><p>{NOTICE} <a href="{TABLE_HREF}">details</a></p>
</noscript><tr><td>row</td></tr></table>
<p>Visible body content.</p>
</body>
</html>"""

# Same document without any visible notice; only the head literal remains.
NO_NOTICE_DOCUMENT = f"""<html>
<head>
<link rel="alternate" href="{HEAD_ONLY}">
<noscript><noframes data-decoy="hidden">{NOTICE} {BODY_HREF}</noframes></noscript>
</head>
<body>
<table><tr><td>row</td></tr></table>
<p>Visible body content.</p>
</body>
</html>"""

SHORT_FRAGMENT = f"""<noscript><link rel="alternate" href="{FRAGMENT_HREF}"></noscript>
<noscript><p>{NOTICE} <a href="{FRAGMENT_HREF}">details</a></p></noscript>
<tr><td>fragment row</td></tr>
<div>Visible fragment content.</div>"""

# Same fragment without a visible notice; only raw-text fallback remains.
NO_NOTICE_FRAGMENT = f"""<noscript><noframes data-decoy="hidden">{NOTICE}>
{FRAGMENT_HREF}</noframes></noscript>
<tr><td>fragment row</td></tr>
<div>Visible fragment content.</div>"""


def local_name(element):
    if not isinstance(element.tag, str):
        return None
    return element.tag.rsplit("}", 1)[-1]


def parse_document(source, scripting):
    parser = HTMLParser(namespace_html_elements=False)
    return parser.parse(source, full_tree=True, scripting=scripting)


def parse_fragment(source, container, scripting):
    parser = HTMLParser(namespace_html_elements=False)
    return parser.parse_fragment(source, container=container, scripting=scripting)


def parents_of(root):
    return {child: parent for parent in root.iter() for child in parent}


def chain(root, node):
    parents = parents_of(root)
    names = []
    while node is not None:
        names.append(local_name(node))
        node = parents.get(node)
    return tuple(reversed(names))


def preview_root(root):
    if local_name(root) == "DOCUMENT_ROOT":
        return next(node for node in root.iter() if local_name(node) == "body")
    return root


def visible_notices(root):
    """Return real notice paragraphs: ``<p>`` holding NOTICE and an anchor."""
    parents = parents_of(root)
    found = []
    for anchor in preview_root(root).iter():
        if local_name(anchor) != "a" or not anchor.get("href"):
            continue
        holder = parents.get(anchor)
        while holder is not None and local_name(holder) != "p":
            holder = parents.get(holder)
        if holder is None:
            continue
        text = " ".join(part for part in holder.itertext() if part)
        if NOTICE not in text:
            continue
        found.append((anchor.get("href"), chain(root, holder), tuple(
            local_name(child) for child in holder)))
    return found


def preview_paragraphs(root):
    """Renderer view: notices that are real body paragraphs."""
    return visible_notices(root)


def index_links(root):
    """Navigation-index view: links carried by real notice paragraphs."""
    return [href for href, _, _ in visible_notices(root)]


def leaf_literal_holders(root):
    """Return leaf elements whose inline text carries NOTICE."""
    return [
        (local_name(node), chain(root, node))
        for node in root.iter()
        if NOTICE in (node.text or "") and not len(node)
    ]


# Handwritten parent map for scripting off:
#
#   body
#     noscript                     <- real body fallback, parent: body
#       p                          <- NOTICE, parent: noscript
#         a[href=/body-fallback]   <- index link, parent: p
#     noscript                     <- fostered out of <table>, parent: body
#       p                          <- NOTICE, parent: noscript
#         a[href=/table-fostered]  <- index link, parent: p
#     table                        <- repaired table retained, parent: body
#       tbody > tr > td
#   head
#     link[href=/only-head]        <- belongs to head, not a notice
#     noscript
#       noframes                   <- literal raw text, parent: noscript
#
DOCUMENT_SCRIPTING_OFF = [
    (BODY_HREF, ("DOCUMENT_ROOT", "html", "body", "noscript", "p"), ("a",)),
    (TABLE_HREF, ("DOCUMENT_ROOT", "html", "body", "noscript", "p"), ("a",)),
]
DOCUMENT_SCRIPTING_ON = []
# Fragment parent map (body and table containers):
#
#   DOCUMENT_FRAGMENT
#     noscript                     <- link-only fallback, parent: fragment
#       link[href=/fragment-notice]
#     noscript                     <- real fallback, parent: fragment
#       p                          <- NOTICE, parent: noscript
#         a[href=/fragment-notice]
#     div                          <- visible fragment content
#
# In the table container, the repaired row container (tbody > tr > td)
# appears as a sibling; the notice node and its parents do not move.
FRAGMENT_OFF = [
    (FRAGMENT_HREF, ("DOCUMENT_FRAGMENT", "noscript", "p"), ("a",)),
]


@pytest.mark.parametrize(
    ("scripting", "expected"),
    [(False, DOCUMENT_SCRIPTING_OFF), (True, DOCUMENT_SCRIPTING_ON)],
    ids=("scripting-off", "scripting-on"),
)
def test_short_document_preview_uses_visible_notices(scripting, expected):
    root = parse_document(SHORT_DOCUMENT, scripting)
    assert preview_paragraphs(root) == expected
    assert index_links(root) == [href for href, _, _ in expected]


@pytest.mark.parametrize(
    ("scripting", "expected"),
    [(False, DOCUMENT_SCRIPTING_OFF), (True, DOCUMENT_SCRIPTING_ON)],
    ids=("scripting-off", "scripting-on"),
)
@pytest.mark.parametrize("container", ["body", "table"])
def test_short_fragment_preview_uses_visible_notices(container, scripting, expected):
    root = parse_fragment(SHORT_FRAGMENT, container, scripting)
    expected = [] if scripting else FRAGMENT_OFF
    assert preview_paragraphs(root) == expected
    assert index_links(root) == [href for href, _, _ in expected]


@pytest.mark.parametrize(
    ("scripting", "expected"),
    [
        (False, [(
            "noframes",
            ("DOCUMENT_ROOT", "html", "head", "noscript", "noframes"),
        )]),
        (True, [
            ("noscript", ("DOCUMENT_ROOT", "html", "head", "noscript")),
            ("noscript", ("DOCUMENT_ROOT", "html", "body", "noscript")),
            ("noscript", ("DOCUMENT_ROOT", "html", "body", "noscript")),
        ]),
    ],
    ids=("scripting-off", "scripting-on"),
)
def test_short_document_literal_holders_are_not_notices(scripting, expected):
    root = parse_document(SHORT_DOCUMENT, scripting)
    assert leaf_literal_holders(root) == expected


def test_table_repair_moves_container_but_not_notice():
    body_root = parse_fragment(SHORT_FRAGMENT, "body", scripting=False)
    table_root = parse_fragment(SHORT_FRAGMENT, "table", scripting=False)

    assert [local_name(child) for child in body_root] == ["noscript", "noscript", "div"]
    assert [local_name(child) for child in table_root] == [
        "noscript", "noscript", "tbody", "div"]
    assert visible_notices(body_root) == visible_notices(table_root) == FRAGMENT_OFF

    # The visible notice is not inside the repaired row container.
    notice_path = FRAGMENT_OFF[0][1]
    assert notice_path == ("DOCUMENT_FRAGMENT", "noscript", "p")


def test_document_foster_parented_notice_is_outside_table():
    root = parse_document(SHORT_DOCUMENT, scripting=False)
    body = preview_root(root)
    table = next(node for node in body.iter() if local_name(node) == "table")

    for _, holder_path, _ in visible_notices(root):
        assert holder_path[-2] == "noscript"
        assert holder_path[2] == "body"

    assert local_name(parents_of(root)[table]) == "body"
    assert [local_name(child) for child in table.iter()][1:3] == ["tbody", "tr"]
    assert all(
        NOTICE not in (node.text or "")
        for node in table.iter()
        if local_name(node) in ("p", "noscript")
    )


def _snapshot(root):
    parts = []
    for node in root.iter():
        parts.append((
            chain(root, node),
            local_name(node),
            tuple(sorted(node.attrib.items())),
            node.text,
            node.tail,
        ))
    return parts


def test_first_document_parse_survives_scripting_toggle():
    parser = HTMLParser(namespace_html_elements=False)
    first = parser.parse(SHORT_DOCUMENT, full_tree=True, scripting=False)
    before = _snapshot(first)

    parser.parse(SHORT_DOCUMENT, full_tree=True, scripting=True)

    assert _snapshot(first) == before
    assert visible_notices(first) == DOCUMENT_SCRIPTING_OFF


def test_first_fragment_parse_survives_scripting_toggle():
    parser = HTMLParser(namespace_html_elements=False)
    first = parser.parse_fragment(SHORT_FRAGMENT, container="table", scripting=False)
    before = _snapshot(first)

    parser.parse_fragment(SHORT_FRAGMENT, container="body", scripting=True)

    assert _snapshot(first) == before
    assert visible_notices(first) == FRAGMENT_OFF


def text_only_stand_in(root):
    """Search matching text only; ignore element structure and parents."""
    return [
        text
        for node in root.iter()
        for text in node.itertext()
        if text and NOTICE in text
    ]


def test_literal_only_search_passes_where_real_notice_is_missing():
    scripted_root = parse_document(SHORT_DOCUMENT, scripting=True)
    assert visible_notices(scripted_root) == []
    assert text_only_stand_in(scripted_root)

    for container in ("body", "table"):
        no_notice = parse_fragment(NO_NOTICE_FRAGMENT, container, scripting=False)
        assert text_only_stand_in(no_notice)
        assert visible_notices(no_notice) == []


def test_text_only_stand_in_disagrees_with_real_navigation_index():
    """The naive text search returns decoy strings; the index returns links."""
    root = parse_document(NO_NOTICE_DOCUMENT, scripting=False)
    text_hits = text_only_stand_in(root)
    assert text_hits
    assert all(hit.strip().endswith(BODY_HREF) for hit in text_hits)

    assert visible_notices(root) == []
    assert [href for href, _, _ in visible_notices(root)] == []


def test_renderer_handoff_keeps_only_body_visible_notice():
    root = parse_document(SHORT_DOCUMENT, scripting=False)
    body = preview_root(root)
    body_notices = visible_notices(body)
    assert len(body_notices) == 2
    assert [path for _, path, _ in body_notices] == [
        ("body", "noscript", "p"),
        ("body", "noscript", "p"),
    ]
    assert [local_name(child) for child in body] == [
        "noscript", "noscript", "table", "p"]
    assert HEAD_ONLY not in [href for href, _, _ in body_notices]
    assert leaf_literal_holders(body) == []


def test_regression_fails_when_real_visible_notice_is_missing():
    no_notice_root = parse_document(NO_NOTICE_DOCUMENT, scripting=False)

    assert text_only_stand_in(no_notice_root)  # the test double still passes
    assert visible_notices(no_notice_root) == []
    assert visible_notices(no_notice_root) != DOCUMENT_SCRIPTING_OFF
    assert any(
        local_name(node) == "noframes" and NOTICE in (node.text or "")
        for node in no_notice_root.iter()
    )
