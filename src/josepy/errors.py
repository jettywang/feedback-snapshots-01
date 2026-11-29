"""JOSE errors."""

from collections.abc import Iterable
from typing import Any


class Error(Exception):
    """Generic JOSE Error."""


class DeserializationError(Error):
    """JSON deserialization error."""

    def __str__(self) -> str:
        return "Deserialization error: {0}".format(super().__str__())


class SerializationError(Error):
    """JSON serialization error."""


class HeaderCoverageError(Error):
    """A required JWS header field did not satisfy the declared policy.

    :ivar str policy: Name of the policy that rejected the header.
    :ivar tuple fields: Header parameter names that did not satisfy the policy.
    :ivar tuple reasons: Human readable rejection reasons.

    """

    def __init__(
        self, policy: str, fields: Iterable[str], reasons: Iterable[str]
    ) -> None:
        self.policy = policy
        self.fields = tuple(fields)
        self.reasons = tuple(reasons)
        super().__init__("; ".join(self.reasons))


class UnrecognizedTypeError(DeserializationError):
    """Unrecognized type error.

    :ivar str typ: The unrecognized type of the JSON object.
    :ivar jobj: Full JSON object.

    """

    def __init__(self, typ: str, jobj: Any) -> None:
        self.typ = typ
        self.jobj = jobj
        super().__init__(str(self))

    def __str__(self) -> str:
        return "{0} was not recognized, full message: {1}".format(self.typ, self.jobj)
