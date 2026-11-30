"""Disclosure-aware diagnostics for redirect URI mismatches.

A redirect URI that matches none of the values registered for an application has
to be explainable to the people on call, but the raw URI can carry business
fields in its query string (a tenant, an order number, a test-session token) and
its fragment, and a registered URI is the application's own configuration. This
module turns a rejected URI into two views of the same event:

* a *public* view that names only what a team-shared log may hold -- the
  application, the matching stage and a stable failure category, plus a redacted
  URI with no query values and no fragment; and
* a *private* view that keeps the full detail for the application's own
  administrator, who is allowed to see it.

Nothing here touches the database or a logger: callers decide where each view is
allowed to go. The redaction and the category mapping are pure functions so the
decision of what is disclosed is testable on its own.
"""

from urllib.parse import urlsplit


# Matching stages, named for where in the flow the comparison happened. They are
# the vocabulary a shared diagnostic uses, so they are stable identifiers rather
# than free text.
STAGE_AUTHORIZATION = "authorization"
STAGE_TOKEN = "token"

# Stable failure categories. A category describes *what kind* of mismatch
# occurred without revealing the registered value or any business field carried
# in the request. ``UNREGISTERED_URI`` is the catch-all for an otherwise
# well-formed URI that simply is not one of the registered callbacks.
CATEGORY_FRAGMENT_PRESENT = "fragment_present"
CATEGORY_USERINFO_PRESENT = "userinfo_present"
CATEGORY_MALFORMED_PORT = "malformed_port"
CATEGORY_SCHEME_MISMATCH = "scheme_mismatch"
CATEGORY_HOST_MISMATCH = "host_mismatch"
CATEGORY_PORT_MISMATCH = "port_mismatch"
CATEGORY_PATH_MISMATCH = "path_mismatch"
CATEGORY_QUERY_MISMATCH = "query_mismatch"
CATEGORY_UNREGISTERED_URI = "unregistered_uri"
CATEGORY_MALFORMED_URI = "malformed_uri"

# Marker substituted for every query value and for a fragment. The marker names
# the component it replaces without carrying its content; parameter *names* are
# kept because they are structural, not values.
REDACTED_VALUE = "[REDACTED]"

# A reason string (the vocabulary of check_redirect_to_uri_allowed) mapped to a
# public category. Ordered so the first matching keyword wins; the reasons are
# toolkit-internal English phrases, so substring matching is sufficient and
# keeps this independent of the matcher's internals.
_REASON_CATEGORY_RULES: tuple[tuple[str, str], ...] = (
    ("fragment", CATEGORY_FRAGMENT_PRESENT),
    ("userinfo", CATEGORY_USERINFO_PRESENT),
    ("malformed port", CATEGORY_MALFORMED_PORT),
    ("scheme differs", CATEGORY_SCHEME_MISMATCH),
    ("hostname", CATEGORY_HOST_MISMATCH),
    ("port differs", CATEGORY_PORT_MISMATCH),
    ("path differs", CATEGORY_PATH_MISMATCH),
    ("query", CATEGORY_QUERY_MISMATCH),
)


def redact_redirect_uri(uri: str | None) -> str:
    """Return a disclosure-safe form of a client-supplied redirect URI.

    The scheme, host, port and path are structural matching components and are
    kept (they are the same parts a shared diagnosis needs); every query
    *value*, the fragment and any userinfo in the authority are removed, so a
    test-session token or other business field riding along in the URL cannot
    reach a shared log. Parameter names are retained because they identify which
    business fields were present without disclosing their values.

    A URI that cannot be split is returned whole only after dropping everything
    from the first ``?`` or ``#``; the caller is still expected to render it
    through its own escaping/truncation helper.
    """
    if not uri:
        return ""

    try:
        parts = urlsplit(uri)
    except ValueError:
        # Malformed IPv6/port etc.: keep at most the bare prefix so a value in a
        # query or fragment is never reflected.
        head = uri
        for delimiter in ("?", "#"):
            head = head.split(delimiter, 1)[0]
        return head

    # Keep parameter names, never values: "tenant=x&order=y" ->
    # "tenant=[REDACTED]&order=[REDACTED]". An empty/whitespace name carries no
    # structural information and is dropped.
    query = ""
    if parts.query:
        names = [pair.split("=", 1)[0] for pair in parts.query.split("&")]
        query = "&".join(f"{name}={REDACTED_VALUE}" for name in names if name)

    if not parts.hostname:
        # Authority-less URI (e.g. a private-use scheme "com.example.app:/cb" or a
        # URN): urlsplit leaves .hostname empty and puts the whole remainder in
        # .path. Rebuild from the original scheme/path rather than inventing "//".
        head = uri.split("?", 1)[0].split("#", 1)[0]
        base = head
    else:
        # Strip userinfo ("https://user:pass@host/") down to the host authority.
        port = f":{parts.port}" if parts.port is not None else ""
        base = f"{parts.scheme}://{parts.hostname}{port}{parts.path}"

    # A fragment is never re-added: its whole content is disclosure-sensitive.
    return f"{base}?{query}" if query else base


def categorize_mismatch(reasons: list[tuple[str | None, str]], uri: str | None = None) -> str:
    """Reduce matcher reasons to a single stable, public failure category.

    :param reasons: ``(candidate, reason)`` pairs produced by
        :func:`oauth2_provider.models.check_redirect_to_uri_allowed`; a
        ``None`` candidate rejects the requested URI itself and is classified
        first, since it explains the failure on its own.
    :param uri: the rejected URI, used only to recognize a URI that could not be
        parsed at all.
    """
    if not reasons:
        return CATEGORY_UNREGISTERED_URI

    # A rejection of the requested URI itself (fragment, userinfo, malformed
    # port) is independent of any registered candidate and explains the failure.
    for candidate, reason in reasons:
        if candidate is None:
            return _category_from_reason(reason)

    try:
        urlsplit(uri or "")
    except ValueError:
        return CATEGORY_MALFORMED_URI

    for _candidate, reason in reasons:
        category = _category_from_reason(reason)
        if category != CATEGORY_UNREGISTERED_URI:
            return category
    return CATEGORY_UNREGISTERED_URI


def _category_from_reason(reason: str) -> str:
    text = reason.lower()
    for keyword, category in _REASON_CATEGORY_RULES:
        if keyword in text:
            return category
    return CATEGORY_UNREGISTERED_URI
