"""Policies for which hyperlink destinations survive an export.

A single DOCX can be published to different audiences.  The internal
knowledge base keeps every link live, while an external/partner export
should keep only navigation inside the same document (such as a table of
contents backed by bookmarks) and collapse off-document destinations to
their visible content: the link text, and any image or caption carried by
the link, are still written to the output.

The policy only decides whether the destination is rendered as a live
link.  It never removes the hyperlink's children, so approved text,
alternative text and image assets are preserved independently of the
destination permission.
"""

from . import documents


POLICY_ALL = "all"
POLICY_DOCUMENT_ANCHORS = "document_anchors"

_POLICY_ALIASES = {
    None: POLICY_ALL,
    "": POLICY_ALL,
    POLICY_ALL: POLICY_ALL,
    "keep_all": POLICY_ALL,
    "full": POLICY_ALL,
    "internal": POLICY_ALL,
    POLICY_DOCUMENT_ANCHORS: POLICY_DOCUMENT_ANCHORS,
    "document": POLICY_DOCUMENT_ANCHORS,
    "anchors": POLICY_DOCUMENT_ANCHORS,
    "document-only": POLICY_DOCUMENT_ANCHORS,
    "internal-anchors": POLICY_DOCUMENT_ANCHORS,
    "external": POLICY_DOCUMENT_ANCHORS,
    "partner": POLICY_DOCUMENT_ANCHORS,
    "redact-external": POLICY_DOCUMENT_ANCHORS,
}


def allow_all_links(hyperlink):
    """Keep every destination, matching Mammoth's default behaviour."""
    return True


def allow_document_anchors(hyperlink):
    """Keep only links that jump to a bookmark within the same document."""
    return hyperlink.anchor is not None


def resolve_link_policy(link_policy):
    """Resolve the ``link_policy`` conversion option to a predicate.

    Accepted values:

    * ``None`` or ``"all"`` (the default): every hyperlink keeps its
      destination.
    * ``"document_anchors"`` (or the ``"external"``/``"partner"``
      aliases): only in-document anchors stay clickable; relationship,
      field and image-click destinations are collapsed to their content.
    * A callable taking a :class:`mammoth.documents.Hyperlink` and
      returning a truthy value keeps that link's destination.  The
      hyperlink carries ``source`` (one of the
      ``documents.LINK_SOURCE_*`` constants), ``href``, ``anchor`` and
      ``target_mode`` so the rule can judge the actual link origin.
    """
    if link_policy is None:
        return allow_all_links

    if callable(link_policy):
        return link_policy

    if isinstance(link_policy, str):
        canonical = _POLICY_ALIASES.get(link_policy)
        if canonical is None:
            raise ValueError(
                "Unknown link_policy {0!r}. Expected {1!r}, {2!r} or a callable.".format(
                    link_policy,
                    POLICY_ALL,
                    POLICY_DOCUMENT_ANCHORS,
                )
            )
        if canonical == POLICY_DOCUMENT_ANCHORS:
            return allow_document_anchors
        return allow_all_links

    raise TypeError(
        "link_policy must be a string or callable, not {0!r}".format(type(link_policy).__name__)
    )


def link_source_name(hyperlink):
    """Return a stable, human-readable name for the link's OOXML origin."""
    source = getattr(hyperlink, "source", None)
    if source is not None:
        return source
    if hyperlink.anchor is not None:
        return documents.LINK_SOURCE_ANCHOR
    return "unknown"
