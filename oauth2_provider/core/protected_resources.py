"""Administrator-approved protected resources (RFC 9728).

A deployment that serves several protected resources publishes one metadata
document per resource, at the RFC 9728 well-known location derived from that
resource's identifier. The identifiers are an operator decision: a resource is
*publicly* identified by an absolute URL the administrator approved, not by
whatever path a request happened to arrive on.

``OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES']`` holds that approval list as a
mapping from resource identifier to its metadata overrides::

    OAUTH2_PROVIDER = {
        "OAUTH2_PROTECTED_RESOURCES": {
            "https://api.example.com/v1": {
                "authorization_servers": ["https://auth.example.com"],
                "scopes_supported": ["read"],
                "resource_name": "Example API v1",
            },
        },
    }

The helpers here parse and validate that setting and derive the metadata URL
from an identifier. They are shared by the settings object, the metadata view,
the protected-resource views/decorators and the DRF authenticator, so every
surface agrees on which identifiers are approved and where their documents live.
"""

from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from django.core.exceptions import ImproperlyConfigured


#: RFC 9728 section 3 well-known URI path suffix.
WELL_KNOWN_PATH = "/.well-known/oauth-protected-resource"

#: Metadata fields a registry entry may override; anything else is a typo and is
#: reported as a configuration error rather than silently ignored.
_ALLOWED_OPTIONS = frozenset(
    {
        "authorization_servers",
        "scopes_supported",
        "resource_name",
        "resource_documentation",
        "resource_policy_uri",
        "resource_tos_uri",
    }
)

_OPTION_FIELDS = {
    "resource_name": "resource_name",
    "resource_documentation": "resource_documentation",
    "resource_policy_uri": "resource_policy_uri",
    "resource_tos_uri": "resource_tos_uri",
}


@dataclass(frozen=True, slots=True)
class ProtectedResource:
    """One administrator-approved RFC 9728 protected resource."""

    identifier: str
    authorization_servers: tuple[str, ...] = ()
    #: ``None`` means "fall back to the server-wide scopes"; an empty tuple means
    #: the resource advertises no scopes and the field is omitted (RFC 9728 §3.2).
    scopes_supported: tuple[str, ...] | None = None
    resource_name: str = ""
    resource_documentation: str = ""
    resource_policy_uri: str = ""
    resource_tos_uri: str = ""


def _is_absolute_uri(value: object, *, allow_query: bool) -> bool:
    """Whether *value* is an absolute URI with a host (RFC 9728 §1.2 shape)."""
    if not isinstance(value, str) or not value:
        return False
    parsed = urlsplit(value)
    # RFC 9728 requires https for resource identifiers. Local development and the
    # Django test client use http, as the toolkit's RFC 8707 resource-indicator
    # support already allows, so accept both here and leave the transport
    # requirement to deployment guidance.
    if parsed.scheme not in ("http", "https"):
        return False
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        return False
    if parsed.fragment or "#" in value:
        return False
    if not allow_query and parsed.query:
        return False
    return True


def is_protected_resource_identifier(value: object) -> bool:
    """Whether *value* is acceptable as an approved resource identifier."""
    return _is_absolute_uri(value, allow_query=True)


def protected_resource_metadata_url(identifier: str) -> str:
    """The RFC 9728 metadata URL derived from *identifier*.

    RFC 9728 section 3 inserts ``/.well-known/oauth-protected-resource`` between
    the host and the identifier's path/query components, removing any terminating
    slash after the host first. For example::

        https://api.example.com            -> https://api.example.com/.well-known/oauth-protected-resource
        https://api.example.com/v1         -> https://api.example.com/.well-known/oauth-protected-resource/v1
        https://api.example.com/v1?x=1     -> https://api.example.com/.well-known/oauth-protected-resource/v1?x=1

    The result is the URL the metadata view must be reachable at and the URL a
    ``WWW-Authenticate`` challenge on that resource advertises, so RFC 9728 §3.3
    validation (the document's ``resource`` must equal the identifier) holds.
    """
    if not is_protected_resource_identifier(identifier):
        raise ImproperlyConfigured(
            f"{identifier!r} is not a valid protected-resource identifier: it must be an "
            "absolute http(s) URL with a host and no fragment."
        )
    parsed = urlsplit(identifier)
    path = parsed.path or ""
    if path == "/":
        path = ""
    elif path.endswith("/"):
        path = path.rstrip("/")
    return urlunsplit((parsed.scheme, parsed.netloc, WELL_KNOWN_PATH + path, parsed.query, ""))


def resolve_resource_metadata_url(identifier: str | None) -> str | None:
    """The metadata URL to advertise for *identifier* (``None`` when it has none).

    A protected-resource view, decorator or authenticator can name its resource by
    identifier; the challenge then advertises that resource's own document, so a
    client that followed the challenge for one mount discovers that mount's
    authorization server rather than a server-wide default. An invalid identifier
    is a configuration error, not a silent fallback.
    """
    if identifier is None:
        return None
    return protected_resource_metadata_url(identifier)


def parse_protected_resources(raw: object) -> dict[str, ProtectedResource]:
    """Parse and validate ``OAUTH2_PROTECTED_RESOURCES``.

    Returns ``{}`` when the setting is unset, preserving the historical behaviour
    where the metadata document is derived entirely from the request. Any malformed
    entry raises :class:`~django.core.exceptions.ImproperlyConfigured` so the
    operator gets a configuration error instead of a silently wrong document.
    """
    if raw is None or raw == {}:
        return {}
    if not isinstance(raw, dict):
        raise ImproperlyConfigured(
            "OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES'] must be a mapping from each "
            "approved resource identifier to a dict of optional metadata overrides "
            f"(got {type(raw).__name__})."
        )

    resources: dict[str, ProtectedResource] = {}
    for identifier, options in raw.items():
        if not is_protected_resource_identifier(identifier):
            raise ImproperlyConfigured(
                "OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES'] has an invalid resource "
                f"identifier {identifier!r}: it must be an absolute http(s) URL with a "
                "host and no fragment."
            )
        if options is None:
            options = {}
        if not isinstance(options, dict):
            raise ImproperlyConfigured(
                "OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES']["
                f"{identifier!r}] must be a dict of metadata overrides (got "
                f"{type(options).__name__})."
            )
        unknown = sorted(set(options) - _ALLOWED_OPTIONS)
        if unknown:
            raise ImproperlyConfigured(
                "OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES']["
                f"{identifier!r}] has unknown option(s) {', '.join(map(repr, unknown))}. "
                f"Supported options: {', '.join(sorted(_ALLOWED_OPTIONS))}."
            )

        authorization_servers = options.get("authorization_servers", ())
        if authorization_servers is None:
            authorization_servers = ()
        if not isinstance(authorization_servers, (list, tuple)):
            raise ImproperlyConfigured(
                "OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES']["
                f"{identifier!r}]['authorization_servers'] must be a list of issuer URLs."
            )
        for server in authorization_servers:
            if not _is_absolute_uri(server, allow_query=False):
                raise ImproperlyConfigured(
                    "OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES']["
                    f"{identifier!r}]['authorization_servers'] contains {server!r}, which "
                    "is not an absolute http(s) issuer URL with a host and no query or "
                    "fragment."
                )

        scopes_supported = options.get("scopes_supported")
        if scopes_supported is not None:
            if not isinstance(scopes_supported, (list, tuple)):
                raise ImproperlyConfigured(
                    "OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES']["
                    f"{identifier!r}]['scopes_supported'] must be a list of scope strings."
                )
            for scope in scopes_supported:
                if not isinstance(scope, str) or not scope or any(char.isspace() for char in scope):
                    raise ImproperlyConfigured(
                        "OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES']["
                        f"{identifier!r}]['scopes_supported'] contains {scope!r}; each "
                        "scope must be a non-empty string without whitespace."
                    )
            scopes_supported = tuple(scopes_supported)

        human_fields = {}
        for option, field in _OPTION_FIELDS.items():
            value = options.get(option, "")
            if value is None:
                value = ""
            if not isinstance(value, str):
                raise ImproperlyConfigured(
                    "OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES']["
                    f"{identifier!r}][{option!r}] must be a string."
                )
            human_fields[field] = value

        resources[identifier] = ProtectedResource(
            identifier=identifier,
            authorization_servers=tuple(authorization_servers),
            scopes_supported=scopes_supported,
            **human_fields,
        )
    return resources
