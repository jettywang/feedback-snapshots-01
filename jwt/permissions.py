"""Endpoint permission projection for verified JWT claims.

The projection is deliberately narrow: it takes the operations granted by one
verified permission claim and intersects them with the operations an endpoint
is allowed to perform.  A missing claim, an explicitly empty claim, or an
omitted endpoint allow-list therefore all result in an empty capability set.

Only the claims that the application explicitly approves for that endpoint are
read.  If several approved claims are present, the first one in policy order
wins; values from later claims are never unioned in, because that could widen
an endpoint's capabilities beyond what one signed claim authorises.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .exceptions import DecodeError

SCOPE_CLAIM = "scope"
"""Legacy, space-delimited string representation of granted operations."""

SCP_CLAIM = "scp"
"""Array-of-strings representation of granted operations."""

APPROVED_PERMISSION_CLAIMS = (SCP_CLAIM, SCOPE_CLAIM)


def _parse_claim_operations(name: str, value: Any) -> frozenset[str]:
    if value is None:
        # An explicit null is treated as an explicitly empty grant, not as a
        # missing claim.  It still selects this claim as the projection source.
        return frozenset()

    if isinstance(value, str):
        return frozenset(value.split())

    if isinstance(value, (list, tuple)):
        operations: set[str] = set()
        for item in value:
            if not isinstance(item, str):
                raise DecodeError(
                    f"Invalid permission claim {name!r}: "
                    "array entries must be strings"
                )
            operations.add(item)
        return frozenset(operations)

    raise DecodeError(
        f"Invalid permission claim {name!r}: expected a string or an array of strings"
    )


def _claim_representation(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, str):
        return "string"
    return "array"


class PermissionPolicy:
    """An endpoint's approved permission claims and its own operation bounds.

    ``allowed_operations`` is the complete set of operations the endpoint is
    permitted to perform, independent of any token.  The projected capability
    set is always ``granted & allowed_operations``; constructing a policy with
    no allowed operations grants nothing.

    ``claims`` lists the approved permission claim names and their precedence
    for this endpoint.  It defaults to both approved representations, newest
    first (``("scp", "scope")``), so legacy tokens that only carry the
    space-delimited ``scope`` string keep working.  Pass an explicit sequence
    to restrict an endpoint to a single representation or to reverse
    precedence.

    The two recognised representations are a space-delimited string and an
    array of strings, which may appear under either ``scope`` or ``scp``.
    When a claim is present, even if it is explicitly empty, it is the source
    used for that projection.  Later claims are not consulted and their values
    are never merged.
    """

    __slots__ = ("_allowed_operations", "_claims")

    def __init__(
        self,
        allowed_operations: Iterable[str] = (),
        *,
        claims: Sequence[str] | None = None,
    ) -> None:
        if isinstance(allowed_operations, str):
            raise TypeError(
                "allowed_operations must be an iterable of operation strings, "
                "not a single string"
            )

        allowed: frozenset[str] = frozenset(allowed_operations)
        for operation in allowed:
            if not isinstance(operation, str):
                raise TypeError("allowed_operations entries must be strings")
            if not operation:
                raise ValueError("allowed_operations entries must not be empty")

        claim_names: tuple[str, ...]
        if claims is None:
            claim_names = APPROVED_PERMISSION_CLAIMS
        else:
            if isinstance(claims, str):
                raise TypeError(
                    "claims must be a sequence of claim names, not a single string"
                )
            claim_names = tuple(claims)
            if not claim_names:
                raise ValueError("claims must contain at least one approved claim")
            for claim in claim_names:
                if not isinstance(claim, str):
                    raise TypeError("claims entries must be strings")
                if not claim:
                    raise ValueError("claims entries must not be empty")
            if len(set(claim_names)) != len(claim_names):
                raise ValueError("claims must not contain duplicates")

        self._allowed_operations = allowed
        self._claims = claim_names

    @property
    def allowed_operations(self) -> frozenset[str]:
        """The endpoint's maximum operation set, as configured."""
        return self._allowed_operations

    @property
    def claims(self) -> tuple[str, ...]:
        """The approved claim names, in precedence order."""
        return self._claims

    def project(self, payload: Mapping[str, Any]) -> PermissionProjection:
        """Project ``payload`` onto this endpoint's operations.

        ``payload`` must already have passed signature and claim validation.
        The first approved claim present in the payload becomes the source;
        absent claims produce an empty projection with ``source=None``.
        """
        source: str | None = None
        representation: str | None = None
        granted: frozenset[str] = frozenset()

        for claim in self._claims:
            if claim in payload:
                value = payload[claim]
                granted = _parse_claim_operations(claim, value)
                source = claim
                representation = _claim_representation(value)
                break

        operations = granted & self._allowed_operations
        return PermissionProjection(
            operations=operations,
            source=source,
            representation=representation,
            payload=payload,
        )

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(allowed_operations={sorted(self._allowed_operations)!r}, "
            f"claims={self._claims!r})"
        )


@dataclass(frozen=True)
class PermissionProjection:
    """The operations an endpoint actually received from one verified token.

    ``operations`` is always a subset of both the token's grant and the
    endpoint's allowed operation set.  ``source`` names the claim that was
    actually consulted (``"scope"``, ``"scp"``, or ``None`` when no approved
    claim was present), and ``representation`` records its form (``"string"``,
    ``"array"``, ``"null"``, or ``None``).

    ``payload`` is the same verified claim set returned by
    :func:`jwt.decode_complete`; the projection does not add, remove, or alter
    any identity claim.
    """

    operations: frozenset[str]
    source: str | None
    representation: str | None
    payload: Mapping[str, Any]

    def permits(self, operation: str) -> bool:
        """Return whether ``operation`` is in the projected capability set."""
        return operation in self.operations

    def __contains__(self, operation: object) -> bool:
        return operation in self.operations

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly summary, with operations in stable order."""
        return {
            "operations": sorted(self.operations),
            "source": self.source,
            "representation": self.representation,
            "payload": self.payload,
        }
