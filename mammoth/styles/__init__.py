import collections


def style(document_matcher, html_path):
    return Style(document_matcher, html_path)


Style = collections.namedtuple("Style", ["document_matcher", "html_path"])


# A parsed style mapping together with where it came from. The source is one
# of "custom" (the style_map passed by the caller), "embedded" (the map stored
# in the .docx) or "default" (Mammoth's built-in map). Priority is the
# zero-based position in the combined map, before any disabled mappings are
# skipped: a lower number means a mapping is considered first.
StyleMapEntry = collections.namedtuple(
    "StyleMapEntry",
    ["source", "text", "style", "enabled", "priority"],
)
