"""The OpenID Connect ``claims`` authentication request parameter (Core 1.0
section 5.5)."""

import json
import math

from oauthlib.common import Request as OauthlibRequest
from oauthlib.oauth2.rfc6749.errors import InvalidRequestError


# The top-level members of a claims request this OP understands (section 5.5).
CLAIMS_REQUEST_MEMBERS = ("userinfo", "id_token")

# The members of an individual claim request this OP understands (section 5.5.1).
CLAIM_REQUEST_MEMBERS = ("essential", "value", "values")

CLAIMS_PARAMETER_URI = "https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter"

# How deeply a requested value / values may nest. Claim values are scalars or
# shallow objects (``address``); a bound keeps every walk over them cheap.
MAX_VALUE_DEPTH = 16

# The largest claims request accepted, as normalized JSON. It is copied onto every
# access token, so it is kept small; real requests are a few hundred bytes.
MAX_CLAIMS_REQUEST_SIZE = 16 * 1024

# Integers beyond this lose precision in JSON implementations that use doubles,
# and in some JSON database columns.
MAX_SAFE_INTEGER = 2**53

# Claims every ID Token carries or the OP sets from the authentication itself, so
# requesting them releases no information about the End-User.
PROTOCOL_CLAIMS = ("sub", "acr", "auth_time")

# The ``claims_source`` values recorded on a grant or access token. They match
# ``oauth2_provider.models.ClaimsSource``; kept here as plain strings so the
# OIDC helpers stay independent of the app registry.
CLAIMS_SOURCE_CONSENT = "consent"
CLAIMS_SOURCE_REQUEST = "request"
CLAIMS_SOURCE_LEGACY = "legacy"


def _invalid(description: str, request: OauthlibRequest | None) -> InvalidRequestError:
    return InvalidRequestError(description=description, uri=CLAIMS_PARAMETER_URI, request=request)


def normalize_claims_request(claims: object, request: OauthlibRequest | None = None) -> dict:
    """
    Validate a parsed ``claims`` request and return it with only the members
    this OP understands.

    ``userinfo`` and ``id_token`` must be JSON objects whose values are ``null``
    or a JSON object (section 5.5.1); ``essential``, when sent, must be a boolean
    and ``values`` an array. Members that are not understood MUST be ignored
    (sections 5.5 and 5.5.1), so any other top-level member, and any member of an
    individual claim request other than ``essential``, ``value`` and ``values``,
    is dropped. A missing or empty value (RFC 6749 section 3.1) is an empty request.

    Raises ``InvalidRequestError`` for a malformed request. Error descriptions
    never repeat the client's claim names, so they stay within the characters
    RFC 6749 section 4.1.2.1 allows.
    """
    if claims is None or claims == "":
        return {}
    if not isinstance(claims, dict):
        raise _invalid("The claims parameter must be a JSON object.", request)

    normalized = {}
    for member in CLAIMS_REQUEST_MEMBERS:
        if member not in claims:
            continue
        requested = claims[member]
        if not isinstance(requested, dict):
            raise _invalid(f"The '{member}' member of the claims parameter must be a JSON object.", request)
        normalized_member = {}
        for name, spec in requested.items():
            if not _is_storable_string(name):
                raise _invalid(f"A claim name in the '{member}' member {_UNSTORABLE_STRING}.", request)
            if spec is None:
                normalized_member[name] = None
                continue
            if not isinstance(spec, dict):
                raise _invalid(
                    f"A claim request in the '{member}' member must be null or a JSON object.", request
                )
            if "essential" in spec and not isinstance(spec["essential"], bool):
                raise _invalid(
                    f"'essential' of a claim request in the '{member}' member must be a boolean.", request
                )
            if "values" in spec and not isinstance(spec["values"], list):
                raise _invalid(
                    f"'values' of a claim request in the '{member}' member must be an array.", request
                )
            for key in ("value", "values"):
                problem = _value_problem(spec[key]) if key in spec else None
                if problem:
                    raise _invalid(f"'{key}' of a claim request in the '{member}' member {problem}.", request)
            normalized_member[name] = {k: v for k, v in spec.items() if k in CLAIM_REQUEST_MEMBERS}
        normalized[member] = normalized_member
    if len(json.dumps(normalized)) > MAX_CLAIMS_REQUEST_SIZE:
        raise _invalid("The claims parameter is too large.", request)
    return normalized


_UNSTORABLE_STRING = "contains a NUL character or invalid Unicode"


def _is_storable_string(value: str) -> bool:
    """Whether a string can be stored and sent on: valid UTF-8 (no lone
    surrogates, which Python's JSON parser accepts) and no NUL, which a
    PostgreSQL ``jsonb`` column cannot hold."""
    if "\x00" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _value_problem(value: object) -> str | None:
    """
    Why a requested ``value`` / ``values`` can't be accepted, or ``None``.

    Python's JSON parser also accepts ``NaN``, ``Infinity``, overflowing numbers
    and lone surrogates, which JSON (and so a JSON database column) cannot hold,
    and nesting deep enough to exhaust the recursion limit of anything that later
    walks it. The walk is iterative, so the check itself cannot.
    """
    stack = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_VALUE_DEPTH:
            return "is nested too deeply"
        if isinstance(item, float) and not math.isfinite(item):
            return "contains a number JSON cannot represent"
        if isinstance(item, (int, float)) and not isinstance(item, bool) and abs(item) > MAX_SAFE_INTEGER:
            return "contains a number too large to compare exactly"
        if isinstance(item, str) and not _is_storable_string(item):
            return _UNSTORABLE_STRING
        if isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)
        elif isinstance(item, dict):
            stack.extend((key, depth + 1) for key in item)
            stack.extend((child, depth + 1) for child in item.values())
    return None


def is_subset_claims_request(subset: dict, original: dict) -> bool:
    """Whether a normalized claims request is a narrowing of ``original``.

    Consent may drop individual claim requests, and may narrow a claim request
    that constrains its value (section 5.5.1): the consented request may keep
    only some of the requested ``value`` / ``values``. It may not broaden one,
    add a claim request, move a claim to the other member, or change
    ``essential``: the claim's destination (``id_token`` or ``userinfo``) and
    its ``essential`` semantics are fixed by the request the End-User consented
    to. A claim request that was unconstrained may be kept or dropped, but not
    given a value constraint the client did not request.

    ``is_subset_claims_request`` only answers the question; use
    :func:`narrowed_claims_request` to get the effective consented request with
    the original ``essential`` values carried over.
    """
    return narrowed_claims_request(subset, original) is not None


def narrowed_claims_request(consented: dict, original: dict) -> dict | None:
    """
    The effective claims request after consent, or ``None`` if *consented* is
    not a narrowing of *original* (see :func:`is_subset_claims_request`).

    ``essential`` semantics come from the request the End-User was shown: when
    consent omits ``essential`` from a claim request, the original value is
    carried into the result. ``value`` and ``values`` are kept as consent
    stated them, narrowed to a subset of the originally allowed values.
    """
    effective = {}
    for member, requested in consented.items():
        if member not in original:
            return None
        effective_member = {}
        for name, spec in requested.items():
            if name not in original[member]:
                return None
            original_spec = original[member][name]
            if not _claim_request_narrows(spec, original_spec):
                return None
            effective_member[name] = _with_original_essential(spec, original_spec)
        effective[member] = effective_member
    return effective


def _allowed_values(spec: object) -> list | None:
    """The values a normalized claim request allows, or ``None`` when it does
    not constrain the value."""
    if not isinstance(spec, dict):
        return None
    if "value" in spec:
        return [spec["value"]]
    values = spec.get("values")
    if isinstance(values, list):
        return values
    return None


def _essential(spec: object) -> bool:
    """Whether an individual claim request marks the claim essential. A missing
    ``essential`` means the same as ``false`` (section 5.5.1)."""
    return isinstance(spec, dict) and spec.get("essential") is True


def _claim_request_narrows(spec: object, original: object) -> bool:
    """Whether one individual claim request is a narrowing of ``original``."""
    if spec is not None and not isinstance(spec, dict):
        return False
    if original is not None and not isinstance(original, dict):
        return False
    consented = spec or {}
    requested = original or {}

    # essential is part of the authorization, not of the value selection: consent
    # may omit it (the original's value is carried), but may not flip it.
    if "essential" in consented and _essential(consented) != _essential(requested):
        return False

    original_values = _allowed_values(requested)
    consented_values = _allowed_values(consented)
    if original_values is None:
        # The client requested the claim unconstrained. Consent may keep that or
        # drop the claim, but adding a value constraint would be a new, narrower
        # request the End-User was never shown, not a narrowing of this one.
        return consented_values is None
    if consented_values is None:
        # Dropping the constraint would broaden the claim to every value.
        return False
    # An empty ``values`` array allows no value at all: a narrowing, not a broadening.
    return all(
        any(_json_equal(value, allowed) for allowed in original_values) for value in consented_values
    )


def _with_original_essential(spec: object, original: object) -> object:
    """Carry the original ``essential`` into a consented claim request.

    ``essential`` is decided by the request the End-User was shown, so it is
    removed from the consented request and copied from the original: ``true``
    when the original had it, absent otherwise (the default is ``false``). A
    bare ``null`` claim request stays ``null`` unless the original marked it
    essential.
    """
    if spec is None:
        return {"essential": True} if _essential(original) else None
    effective = {k: v for k, v in spec.items() if k != "essential"}
    if _essential(original):
        effective["essential"] = True
    return effective


def requests_claim_value(spec: object) -> bool:
    """Whether an individual claim request asks for a particular ``value`` or
    one of ``values`` (section 5.5.1)."""
    return isinstance(spec, dict) and ("value" in spec or isinstance(spec.get("values"), list))


def requested_claim_names(claims: object) -> set[str]:
    """The names of the individual claims a normalized claims request asks for,
    for the ID Token and UserInfo together, other than the protocol claims
    (``sub``, ``acr``, ``auth_time``), which release nothing about the End-User."""
    if not isinstance(claims, dict):
        return set()
    names = set()
    for member in CLAIMS_REQUEST_MEMBERS:
        requested = claims.get(member)
        if isinstance(requested, dict):
            names.update(requested)
    return names - set(PROTOCOL_CLAIMS)


def claims_request_covered(requested: object, granted: object) -> bool:
    """
    Whether an earlier authorization's claims request *granted* covers the
    claims *requested* now, per member (``id_token`` or ``userinfo``).

    A claim approved for one member does not cover the same-named claim for the
    other: the End-User approves each destination separately. A value constraint
    must be at least as broad in *granted*: a request for an unconstrained claim
    is not covered by a consent narrowed to particular values, and a narrowed
    request is covered only by a consent that allows every value it names.
    ``essential`` is informational (section 5.5.1), so it does not affect
    coverage.
    """
    if not isinstance(requested, dict):
        return True
    if not isinstance(granted, dict):
        return False
    for member in CLAIMS_REQUEST_MEMBERS:
        wanted = requested.get(member)
        if not isinstance(wanted, dict):
            continue
        allowed = granted.get(member)
        if not isinstance(allowed, dict):
            return False
        for name, spec in wanted.items():
            if name not in allowed:
                return False
            wanted_values = _allowed_values(spec)
            granted_values = _allowed_values(allowed[name])
            if wanted_values is None:
                # An unconstrained request could release any value, so a consent
                # narrowed to particular values does not cover it.
                if granted_values is not None:
                    return False
                continue
            if granted_values is None:
                # The consent allows any value, so it covers the narrower request.
                continue
            if not all(any(_json_equal(value, ok) for ok in granted_values) for value in wanted_values):
                return False
    return True


def _json_equal(a: object, b: object) -> bool:
    """Equality of two JSON values, which, unlike Python's, never equates a
    boolean with a number (``true`` is not ``1``), at any depth."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    return a == b


def claim_value_matches(value: object, spec: dict | None) -> bool:
    """
    Whether a claim value satisfies an individual claim request.

    A claim requested with ``value`` or ``values`` is returned only when its
    value equals the requested one, or one of them (section 5.5.1).
    """
    if not isinstance(spec, dict):
        return True
    # Compare the claim as it is sent, so a UUID matches its string and a tuple its array.
    try:
        value = json.loads(json.dumps(value, default=str))
    except (TypeError, ValueError):
        # Not serializable as is (a circular structure, a tuple as a key): compare
        # the value the validator supplied, unchanged.
        pass
    if "value" in spec:
        return _json_equal(value, spec["value"])
    if isinstance(spec.get("values"), list):
        return any(_json_equal(value, requested) for requested in spec["values"])
    return True


def safe_normalize_claims_request(claims: object) -> dict:
    """
    ``normalize_claims_request`` for a claims request that was already accepted,
    or that could not be refused, such as one restored from a grant or token:
    a malformed request is treated as empty rather than raising.
    """
    if not isinstance(claims, dict):
        return {}
    try:
        return normalize_claims_request(claims)
    except InvalidRequestError:
        return {}
