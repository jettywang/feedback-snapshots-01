from __future__ import annotations

from typing import Any


class FunctionGateError(Exception):
    """Base class for every failure raised by the approval gateway."""

    code = "GATE_ERROR"

    def __init__(self, message: str, **detail: Any) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail

    @property
    def identifiable_result(self) -> dict[str, Any]:
        """Structured, machine-readable representation used by reports/tests."""
        return {"code": self.code, "message": self.message, "detail": self.detail}


class UnregisteredFunction(FunctionGateError):
    """SQL text names a function the managed ledger has never registered."""

    code = "UNREGISTERED_FUNCTION"


class UnconfirmedArity(FunctionGateError):
    """The function name is managed, but this argument count is not approved."""

    code = "UNCONFIRMED_ARITY"


class UnconfirmedImplementation(FunctionGateError):
    """The live implementation id no longer matches the approved registration."""

    code = "UNCONFIRMED_IMPLEMENTATION"
