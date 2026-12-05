"""Audit helpers for style-map provenance and paragraph classification.

The audit deliberately separates three facts that can otherwise be confused:

* the Word style that was read from the document (``style_id``/``style_name``);
* the style-map rule and source that actually won during matching;
* the HTML node type that the converter actually produced.

Publishing level is derived from the Word style label only. A mapping rule or
an output tag cannot promote or demote the level.
"""
import collections
import re

from . import html_paths


StyleAudit = collections.namedtuple("StyleAudit", ["mappings", "paragraphs", "options", "warnings"])


def style_audit(mappings, paragraphs, options=None):
    if options is None:
        options = {}
    return StyleAudit(mappings=mappings, paragraphs=paragraphs, options=options, warnings=[])


def with_warnings(audit, warnings):
    return audit._replace(warnings=list(warnings))


MappingCandidate = collections.namedtuple(
    "MappingCandidate",
    ["source", "text", "priority", "enabled", "matched", "reason"],
)


ParagraphStyleAudit = collections.namedtuple(
    "ParagraphStyleAudit",
    [
        "index",
        "text",
        "style_id",
        "style_name",
        "style_resolution",
        "matched_mapping",
        "mapping_source",
        "mapping_priority",
        "mapping_candidates",
        "fallback",
        "fallback_mapping",
        "node_type",
        "node_is_fresh",
        "html_path",
        "label",
        "label_evidence",
        "level",
        "level_evidence",
    ],
)


StyleClassification = collections.namedtuple(
    "StyleClassification",
    ["label", "label_evidence", "level", "level_evidence"],
)


def style_audit(mappings, paragraphs, options=None):
    if options is None:
        options = {}
    return StyleAudit(mappings=mappings, paragraphs=paragraphs, options=options, warnings=[])


def with_warnings(audit, warnings):
    return audit._replace(warnings=list(warnings))


_LEVEL_BY_NORMALISED_LABEL = {
    "internalnote": ("internal", "internal note"),
    "internalnotes": ("internal", "internal note"),
    "internal": ("internal", "internal"),
    "internalremark": ("internal", "internal remark"),
    "internalremarks": ("internal", "internal remark"),
    "内部备注": ("internal", "internal note"),
    "内部批注": ("internal", "internal note"),
    "confidential": ("confidential", "confidential"),
    "机密": ("confidential", "confidential"),
    "public": ("public", "public"),
    "publicnote": ("public", "public note"),
}


def classify_style(style_id, style_name):
    """Classify a Word paragraph or run style.

    Only the original style label is used. Unknown labels are
    ``unclassified``: they must be confirmed by a human rather than inferred
    from the HTML.
    """
    candidates = []
    if style_name is not None:
        candidates.append((style_name, "style-name"))
    if style_id is not None:
        candidates.append((style_id, "style-id"))

    for label, evidence in candidates:
        level_and_description = _LEVEL_BY_NORMALISED_LABEL.get(_normalise(label))
        if level_and_description is not None:
            level, description = level_and_description
            return StyleClassification(
                label=label,
                label_evidence=evidence,
                level=level,
                level_evidence="{0} {1!r} is an {2} label".format(
                    evidence, label, description),
            )

    if candidates:
        label, evidence = candidates[0]
        return StyleClassification(
            label=label,
            label_evidence=evidence,
            level="unclassified",
            level_evidence="{0} {1!r} has no approved publication level; confirm manually".format(
                evidence, label),
        )
    else:
        return StyleClassification(
            label=None,
            label_evidence=None,
            level="unclassified",
            level_evidence="no Word style label was present; confirm manually",
        )


def infer_style_resolution(style_id, style_name):
    """Explain how the Word style itself resolved.

    * ``document``: a style name was available alongside the style ID;
    * ``style-id-only``: the document referenced the ID but its definition was
      not read from the styles part, so only the ID is available;
    * ``none``: no Word style was attached to the paragraph.
    """
    if style_id is None and style_name is None:
        return "none"
    if style_name is None and style_id is not None:
        return "style-id-only"
    return "document"


def describe_html_path(html_path):
    if html_path is html_paths.ignore:
        return "!"
    if not html_path.elements:
        return ""
    return " > ".join(
        _describe_path_element(element)
        for element in html_path.elements
    )


def _describe_path_element(element):
    tag = element.tag
    description = "|".join(tag.tag_names)
    class_names = tag.attributes.get("class")
    if class_names:
        description += "." + ".".join(class_names.split(" "))
    return description


def node_type_of(html_path):
    if html_path is html_paths.ignore or not html_path.elements:
        return None
    return html_path.elements[-1].tag.tag_name


def node_is_fresh(html_path):
    if html_path is html_paths.ignore or not html_path.elements:
        return None
    return not html_path.elements[-1].tag.collapsible


def _normalise(value):
    return re.sub(r"[^0-9a-z一-鿿]+", "", value.casefold())



def audit_as_dict(style_audit):
    return {
        "options": style_audit.options,
        "mappings": mapping_audit_as_dict(style_audit.mappings),
        "paragraphs": paragraph_audit_as_dict(style_audit.paragraphs),
        "warnings": [
            {"type": message.type, "message": message.message}
            for message in style_audit.warnings
        ],
    }


def mapping_audit_as_dict(mappings):
    return [
        {
            "source": entry.source,
            "text": entry.text,
            "enabled": entry.enabled,
            "priority": entry.priority,
            "html_path": describe_html_path(entry.style.html_path),
            "node_type": node_type_of(entry.style.html_path),
        }
        for entry in mappings
    ]


def paragraph_audit_as_dict(paragraphs):
    return [
        {
            "index": paragraph.index,
            "text": paragraph.text,
            "style_id": paragraph.style_id,
            "style_name": paragraph.style_name,
            "style_resolution": paragraph.style_resolution,
            "matched_mapping": paragraph.matched_mapping,
            "mapping_source": paragraph.mapping_source,
            "mapping_priority": paragraph.mapping_priority,
            "fallback": paragraph.fallback,
            "fallback_mapping": paragraph.fallback_mapping,
            "node_type": paragraph.node_type,
            "node_is_fresh": paragraph.node_is_fresh,
            "html_path": paragraph.html_path,
            "label": paragraph.label,
            "label_evidence": paragraph.label_evidence,
            "level": paragraph.level,
            "level_evidence": paragraph.level_evidence,
            "mapping_candidates": [
                {
                    "source": candidate.source,
                    "text": candidate.text,
                    "priority": candidate.priority,
                    "enabled": candidate.enabled,
                    "matched": candidate.matched,
                    "reason": candidate.reason,
                }
                for candidate in paragraph.mapping_candidates
            ],
        }
        for paragraph in paragraphs
    ]
