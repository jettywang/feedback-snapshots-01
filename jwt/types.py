from typing import Any, Callable, List, Optional, TypedDict, Union

JWKDict = dict[str, Any]

HashlibHash = Callable[..., Any]


class AudienceDecision(TypedDict, total=False):
    """Outcome of the audience (``aud``) check for one decoded token.

    Returned in ``decode_complete()`` under the ``"audience"`` key when the
    caller asked for it (or when ``strict_aud_set`` is enabled), and written
    into the optional ``audience_decision`` mapping of ``decode()``.
    """

    policy: str
    """How the claim was evaluated: ``"any"`` (ordinary single-value or
    any-of check), ``"strict"`` (``strict_aud``), ``"exact_set"``
    (``strict_aud_set``), ``"exact"`` (token claim accepted without an
    explicit audience), or ``"unchecked"`` when the token had no ``aud``."""
    matched: bool
    """Whether the token audience satisfied the check."""
    matched_audience: Union[str, List[str]]
    """The audience value(s) that satisfied the check, taken from the token."""
    claims: Any
    """The real ``aud`` claim as it appeared in the token, before matching."""
    expected: Optional[List[str]]
    """The audience value(s) the caller supplied, normalised to a list."""
    source: str
    """Where ``matched_audience`` was derived from; currently ``"claim"``."""


class SigOptions(TypedDict, total=False):
    """Options for PyJWS class (TypedDict). Note that this is a smaller set of options than
    for :py:func:`jwt.decode()`."""

    verify_signature: bool
    """verify the JWT cryptographic signature"""
    enforce_minimum_key_length: bool
    """Default: ``False``. Raise :py:class:`jwt.exceptions.InvalidKeyError` instead of warning when keys are below minimum recommended length."""


class Options(TypedDict, total=False):
    """Options for :py:func:`jwt.decode()` and :py:func:`jwt.decode_complete()` (TypedDict).

    .. warning::

        Some claims, such as ``exp``, ``iat``, ``jti``, ``nbf``, and ``sub``,
        will only be verified if present. Please refer to the documentation below
        for which ones, and make sure to include them in the ``require`` param
        if you want to make sure that they are always present (and therefore always verified
        if ``verify_{claim} = True`` for that claim).
    """

    verify_signature: bool
    """Default: ``True``. Verify the JWT cryptographic signature."""
    require: list[str]
    """Default: ``[]``. List of claims that must be present.
          Example: ``require=["exp", "iat", "nbf"]``.
          **Only verifies that the claims exists**. Does not verify that the claims are valid."""
    strict_aud: bool
    """Default: ``False``. (requires ``verify_aud=True``) Check that the ``aud`` claim is a single value (not a list), and matches ``audience`` exactly."""
    strict_aud_set: bool
    """Default: ``False``. (requires ``verify_aud=True``) Require the ``aud`` claim to list exactly the set of audiences supplied in ``audience``, in any order. Unlike ``strict_aud``, this accepts list claims and list audiences."""
    verify_aud: bool
    """Default: ``verify_signature``. Check that ``aud`` (audience) claim matches ``audience``."""
    verify_exp: bool
    """Default: ``verify_signature``. Check that ``exp`` (expiration) claim value is in the future (if present in payload). """
    verify_iat: bool
    """Default: ``verify_signature``. Check that ``iat`` (issued at) claim value is an integer (if present in payload). """
    verify_iss: bool
    """Default: ``verify_signature``. Check that ``iss`` (issuer) claim matches ``issuer``. """
    verify_jti: bool
    """Default: ``verify_signature``. Check that ``jti`` (JWT ID) claim is a string (if present in payload). """
    verify_nbf: bool
    """Default: ``verify_signature``. Check that ``nbf`` (not before) claim value is in the past (if present in payload). """
    verify_sub: bool
    """Default: ``verify_signature``. Check that ``sub`` (subject) claim is a string and matches ``subject`` (if present in payload). """
    enforce_minimum_key_length: bool
    """Default: ``False``. Raise :py:class:`jwt.exceptions.InvalidKeyError` instead of warning when keys are below minimum recommended length."""


# The only difference between Options and FullOptions is that FullOptions
# required _every_ value to be there; Options doesn't require any
class FullOptions(TypedDict):
    verify_signature: bool
    require: list[str]
    strict_aud: bool
    strict_aud_set: bool
    verify_aud: bool
    verify_exp: bool
    verify_iat: bool
    verify_iss: bool
    verify_jti: bool
    verify_nbf: bool
    verify_sub: bool
    enforce_minimum_key_length: bool
