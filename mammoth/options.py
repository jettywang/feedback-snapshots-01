from .styles.parser import read_style_mapping
from .styles import StyleMapEntry
from . import results


def read_options(options):
    custom_style_map_text = options.pop("style_map", "") or ""
    embedded_style_map_text = options.pop("embedded_style_map", "") or ""
    include_default_style_map = options.pop("include_default_style_map", True)
    disabled_style_mapping_texts = options.pop("disabled_style_mappings", None) or []

    read_style_map_result = results.combine([
        _read_style_map(custom_style_map_text, "custom"),
        _read_style_map(embedded_style_map_text, "embedded"),
    ])

    custom_style_map, embedded_style_map = read_style_map_result.value
    style_map = custom_style_map + embedded_style_map

    if include_default_style_map:
        style_map += _default_style_map

    style_map = _copy_with_priority(style_map)
    for text in disabled_style_mapping_texts:
        style_map = disable_style_mappings(style_map, text=text)

    # The implicit "paragraph -> p" default is not a rule in the map, but the
    # audit still needs to name it so that a fallback is never confused with
    # an approved mapping. It only applies when no mapping (including the
    # Normal style rule) matched.
    options["paragraph_fallback"] = _paragraph_fallback

    options["ignore_empty_paragraphs"] = options.get("ignore_empty_paragraphs", True)
    options["style_map"] = style_map
    return read_style_map_result.map(lambda _: options)


def _read_style_map(style_text, source):
    lines = list(filter(None, map(_get_line, style_text.split("\n"))))
    entries = []
    for line in lines:
        read_style_mapping_result = read_style_mapping(line)
        entries.append(read_style_mapping_result.map(lambda style: StyleMapEntry(
            source=source,
            text=line,
            style=style,
            enabled=True,
            priority=None,
        )))
    return results.combine(entries).map(lambda entries: [
        entry for entry in entries if entry is not None and entry.style is not None
    ])


def _copy_with_priority(entries):
    return [
        entry._replace(priority=index)
        for index, entry in enumerate(entries)
    ]


def disable_style_mappings(style_map, text=None, source=None):
    """Return a copy of style_map with matching mappings disabled.

    Disabled mappings stay in the audit trail (and keep their original
    priority), but are skipped when matching a paragraph.
    """
    if text is None and source is None:
        raise ValueError("disable_style_mappings needs a text and/or source selector")
    return [
        entry if not _matches(entry, text=text, source=source) else entry._replace(enabled=False)
        for entry in style_map
    ]


def _matches(entry, text, source):
    return (
        (text is None or entry.text == text) and
        (source is None or entry.source == source)
    )


def _get_line(line):
    line = line.strip()
    if line.startswith("#"):
        return None
    else:
        return line


_default_style_map_seed = _read_style_map("""
p.Heading1 => h1:fresh
p.Heading2 => h2:fresh
p.Heading3 => h3:fresh
p.Heading4 => h4:fresh
p.Heading5 => h5:fresh
p.Heading6 => h6:fresh
p[style-name='Heading 1'] => h1:fresh
p[style-name='Heading 2'] => h2:fresh
p[style-name='Heading 3'] => h3:fresh
p[style-name='Heading 4'] => h4:fresh
p[style-name='Heading 5'] => h5:fresh
p[style-name='Heading 6'] => h6:fresh
p[style-name='heading 1'] => h1:fresh
p[style-name='heading 2'] => h2:fresh
p[style-name='heading 3'] => h3:fresh
p[style-name='heading 4'] => h4:fresh
p[style-name='heading 5'] => h5:fresh
p[style-name='heading 6'] => h6:fresh

# Apple Pages
p.Heading => h1:fresh
p[style-name='Heading'] => h1:fresh

r[style-name='Strong'] => strong

p[style-name='footnote text'] => p:fresh
r[style-name='footnote reference'] =>
p[style-name='endnote text'] => p:fresh
r[style-name='endnote reference'] =>
p[style-name='annotation text'] => p:fresh
r[style-name='annotation reference'] =>

# LibreOffice
p[style-name='Footnote'] => p:fresh
r[style-name='Footnote anchor'] =>
p[style-name='Endnote'] => p:fresh
r[style-name='Endnote anchor'] =>

p:unordered-list(1) => ul > li:fresh
p:unordered-list(2) => ul|ol > li > ul > li:fresh
p:unordered-list(3) => ul|ol > li > ul|ol > li > ul > li:fresh
p:unordered-list(4) => ul|ol > li > ul|ol > li > ul|ol > li > ul > li:fresh
p:unordered-list(5) => ul|ol > li > ul|ol > li > ul|ol > li > ul|ol > li > ul > li:fresh
p:ordered-list(1) => ol > li:fresh
p:ordered-list(2) => ul|ol > li > ol > li:fresh
p:ordered-list(3) => ul|ol > li > ul|ol > li > ol > li:fresh
p:ordered-list(4) => ul|ol > li > ul|ol > li > ul|ol > li > ol > li:fresh
p:ordered-list(5) => ul|ol > li > ul|ol > li > ul|ol > li > ul|ol > li > ol > li:fresh

r[style-name='Hyperlink'] =>

p[style-name='Normal'] => p:fresh

# Apple Pages
p.Body => p:fresh
p[style-name='Body'] => p:fresh
""", "default")


assert not _default_style_map_seed.messages
_default_style_map = _default_style_map_seed.value


_paragraph_fallback = "p => p:fresh (built-in default; no style-map rule matched)"
