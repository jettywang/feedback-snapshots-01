# Copyright 2014 Donald Stufft
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import contextlib
from collections.abc import Callable

import nh3

# Optional diagnostic hook that receives the converter's intermediate HTML,
# i.e. the rendered markup before it goes through the page sanitizer. It is a
# development aid only; the rendered page never depends on it being present or
# succeeding.
PreviewCallback = Callable[[str], None]

ALLOWED_TAGS = {
    # Bleach Defaults
    "a", "abbr", "acronym", "b", "blockquote", "code", "em", "i", "li", "ol",
    "strong", "ul",

    # Custom Additions
    "br", "caption", "cite", "col", "colgroup", "dd", "del", "details", "div",
    "dl", "dt", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "img", "p", "pre",
    "span", "sub", "summary", "sup", "table", "tbody", "td", "th", "thead",
    "tr", "tt", "kbd", "var", "input", "section", "aside", "nav", "figure",
    "figcaption", "picture",
}

ALLOWED_ATTRIBUTES = {
    # Bleach Defaults
    "a": {"href", "title"},
    "abbr": {"title"},
    "acronym": {"title"},

    # Custom Additions
    "*": {"id"},
    "hr": {"class"},
    "img": {"src", "width", "height", "alt", "align", "class"},
    "span": {"class"},
    "th": {"align", "class"},
    "td": {"align", "colspan", "rowspan"},
    "div": {"align", "class"},
    "h1": {"align"},
    "h2": {"align"},
    "h3": {"align"},
    "h4": {"align"},
    "h5": {"align"},
    "h6": {"align"},
    "code": {"class"},
    "p": {"align", "class"},
    "pre": {"class", "lang"},
    "ol": {"start"},
    "input": {"type", "checked", "disabled"},
    "aside": {"class"},
    "dd": {"class"},
    "dl": {"class"},
    "dt": {"class"},
    "ul": {"class"},
    "nav": {"class"},
    "figure": {"class"},
}


def clean(
    html: str,
    tags: set[str] | None = None,
    attributes: dict[str, set[str]] | None = None
) -> str | None:
    if tags is None:
        tags = ALLOWED_TAGS
    if attributes is None:
        attributes = ALLOWED_ATTRIBUTES

    try:
        cleaned = nh3.clean(
            html,
            tags=tags,
            attributes=attributes,
            link_rel="nofollow",
            url_schemes={"http", "https", "mailto"},
            set_tag_attribute_values={"input": {"disabled": ""}},
        )
    except ValueError:
        return None
    return cleaned


def publish(
    html: str,
    tags: set[str] | None = None,
    attributes: dict[str, set[str]] | None = None,
    preview: PreviewCallback | None = None,
) -> str | None:
    """Hand the converter's rendered markup off to the page sanitizer.

    Every renderer (rST, Markdown, plain text) funnels its output through this
    single handoff point: the converters keep responsibility for their own
    document structure and enhancements, while only the sanitized result is
    ever delivered for the actual page.

    ``preview`` is an optional diagnostic callback that is handed the
    intermediate, pre-sanitization HTML. It is never part of the rendering
    contract: a missing callback is simply skipped and a failing one must not
    change or block the sanitized page. Sanitization failure, on the other
    hand, is fatal and returns ``None`` so no unfinished page is delivered.
    """
    if preview is not None:
        with contextlib.suppress(Exception):
            preview(html)

    return clean(html, tags=tags, attributes=attributes)
