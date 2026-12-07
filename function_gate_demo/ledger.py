from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .errors import UnconfirmedImplementation

Function = Callable[..., Any]

RESTRICTED = "restricted"
AUDITOR = "auditor"
ROLES = (RESTRICTED, AUDITOR)


@dataclass(frozen=True)
class Registration:
    """One concrete ``(name, arity) -> implementation`` ledger entry."""

    name: str
    arity: int
    impl_id: str
    function: Function
    approved_for: tuple[str, ...]
    approved_impl_id: str
    deterministic: bool = True

    @property
    def key(self) -> tuple[str, int]:
        return (self.name, self.arity)

    @property
    def is_confirmed(self) -> bool:
        """The live implementation still matches what was approved."""
        return self.impl_id == self.approved_impl_id


@dataclass(frozen=True)
class ReplacementRecord:
    """An explicit, append-only note that an implementation was swapped."""

    name: str
    arity: int
    previous_impl_id: str
    new_impl_id: str
    reason: str
    reapproved: bool = False


class ApprovalLedger:
    """Authoritative registry of managed functions and their approval state.

    The ledger is the single source of truth consulted by the read entry. It
    deliberately keeps the *live* implementation id separate from the *approved*
    id, so an unconfirmed replacement remains visible until explicitly approved.
    """

    def __init__(self) -> None:
        self._registrations: dict[tuple[str, int], Registration] = {}
        self._replacements: list[ReplacementRecord] = []

    def register(
        self,
        name: str,
        arity: int,
        function: Function,
        impl_id: str,
        approved_for: tuple[str, ...],
        approved_impl_id: str | None = None,
        deterministic: bool = True,
    ) -> Registration:
        key = (name.lower(), arity)
        registration = Registration(
            name=key[0],
            arity=arity,
            impl_id=impl_id,
            function=function,
            approved_for=tuple(approved_for),
            approved_impl_id=approved_impl_id if approved_impl_id is not None else impl_id,
            deterministic=deterministic,
        )
        self._registrations[key] = registration
        return registration

    def replace_implementation(
        self,
        name: str,
        arity: int,
        new_impl_id: str,
        new_function: Function,
        reason: str,
    ) -> ReplacementRecord:
        """Swap the live implementation but leave the old approval in place."""
        key = (name.lower(), arity)
        current = self._registrations[key]
        record = ReplacementRecord(
            name=current.name,
            arity=current.arity,
            previous_impl_id=current.impl_id,
            new_impl_id=new_impl_id,
            reason=reason,
            reapproved=False,
        )
        self._replacements.append(record)
        self._registrations[key] = Registration(
            name=current.name,
            arity=current.arity,
            impl_id=new_impl_id,
            function=new_function,
            approved_for=current.approved_for,
            approved_impl_id=current.approved_impl_id,
            deterministic=current.deterministic,
        )
        return record

    def approve_implementation(self, name: str, arity: int) -> ReplacementRecord:
        """Confirm a previously replaced implementation and log the decision."""
        key = (name.lower(), arity)
        current = self._registrations[key]
        if current.is_confirmed:
            raise UnconfirmedImplementation(
                f"{current.name}/{current.arity} already matches its approval",
                name=current.name,
                arity=current.arity,
                impl_id=current.impl_id,
            )
        index = len(self._replacements) - 1
        while index >= 0:
            record = self._replacements[index]
            if (record.name, record.arity) == key:
                self._replacements[index] = ReplacementRecord(
                    name=record.name,
                    arity=record.arity,
                    previous_impl_id=record.previous_impl_id,
                    new_impl_id=record.new_impl_id,
                    reason=record.reason,
                    reapproved=True,
                )
                break
            index -= 1
        self._registrations[key] = Registration(
            name=current.name,
            arity=current.arity,
            impl_id=current.impl_id,
            function=current.function,
            approved_for=current.approved_for,
            approved_impl_id=current.impl_id,
            deterministic=current.deterministic,
        )
        return self._replacements[index]

    def get(self, name: str, arity: int) -> Registration | None:
        return self._registrations.get((name.lower(), arity))

    def is_known_name(self, name: str) -> bool:
        wanted = name.lower()
        return any(item.name == wanted for item in self._registrations.values())

    def is_approved_for(self, name: str, arity: int, role: str) -> bool:
        registration = self.get(name, arity)
        if registration is None or role not in registration.approved_for:
            return False
        return registration.is_confirmed

    def registrations(self) -> tuple[Registration, ...]:
        return tuple(self._registrations.values())

    def replacements(self) -> tuple[ReplacementRecord, ...]:
        return tuple(self._replacements)
