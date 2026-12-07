from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any, Callable

from .errors import UnconfirmedArity, UnconfirmedImplementation, UnregisteredFunction
from .ledger import ApprovalLedger, Registration
from .sql_calls import find_function_calls


@dataclass(frozen=True)
class RegistrationCheck:
    """Result of reconciling one ledger entry with the live SQLite catalog."""

    name: str
    arity: int
    expected_impl_id: str
    registered_in_sqlite: bool
    confirmed: bool
    approved_for: tuple[str, ...]

    @property
    def discrepancy(self) -> bool:
        return (not self.registered_in_sqlite) or (not self.confirmed)


@dataclass(frozen=True)
class QueryOutcome:
    """Identifiable envelope returned for both allowed and denied queries."""

    allowed: bool
    role: str
    sql: str
    rows: tuple[dict[str, Any], ...] = ()
    error_code: str | None = None
    message: str | None = None

    @property
    def denial(self) -> dict[str, Any] | None:
        if self.allowed:
            return None
        return {"code": self.error_code, "message": self.message}


class FunctionGateway:
    """Read entry that reconciles SQL text with the approved function ledger."""

    def __init__(self, conn: sqlite3.Connection, ledger: ApprovalLedger) -> None:
        self.conn = conn
        self.ledger = ledger
        self.execution_log: list[dict[str, Any]] = []
        self._active_role: str | None = None
        self._registered_keys: set[tuple[str, int]] = set()

    def register_all(self) -> None:
        """Register every managed implementation on the SQLite connection."""
        for registration in self.ledger.registrations():
            self._register_one(registration)

    def _register_one(self, registration: Registration) -> None:
        gateway = self
        key = registration.key

        def wrapper(*args: Any) -> Any:
            live = gateway.ledger.get(key[0], key[1])
            impl_id = live.impl_id if live is not None else registration.impl_id
            gateway.execution_log.append(
                {
                    "name": key[0],
                    "arity": key[1],
                    "impl_id": impl_id,
                    "role": gateway._active_role,
                    "args": list(args),
                }
            )
            return registration.function(*args) if live is None else live.function(*args)

        kwargs: dict[str, bool] = {}
        if registration.deterministic:
            try:
                self.conn.create_function(
                    registration.name, registration.arity, wrapper, deterministic=True
                )
            except sqlite3.NotSupportedError:
                kwargs.clear()
                self.conn.create_function(registration.name, registration.arity, wrapper)
        else:
            self.conn.create_function(registration.name, registration.arity, wrapper)
        self._registered_keys.add(key)

    def verify_registrations(self) -> list[RegistrationCheck]:
        """Cross-check each ledger entry against the live SQLite function list."""
        catalog = {
            (row[0].lower(), row[4])
            for row in self.conn.execute("pragma function_list")
            if row[1] == 0
        }
        checks: list[RegistrationCheck] = []
        for registration in self.ledger.registrations():
            checks.append(
                RegistrationCheck(
                    name=registration.name,
                    arity=registration.arity,
                    expected_impl_id=registration.impl_id,
                    registered_in_sqlite=registration.key in catalog,
                    confirmed=registration.is_confirmed,
                    approved_for=registration.approved_for,
                )
            )
        return checks

    def check_sql(self, sql: str, role: str) -> None:
        """Fail closed unless every managed call is approved for this role."""
        for call in find_function_calls(sql):
            registration = self.ledger.get(call.name, call.arity)
            if registration is None:
                if self.ledger.is_known_name(call.name):
                    raise UnconfirmedArity(
                        f"{call.name}/{call.arity} is not an approved arity",
                        name=call.name,
                        arity=call.arity,
                        role=role,
                    )
                raise UnregisteredFunction(
                    f"{call.name}/{call.arity} is not a managed function",
                    name=call.name,
                    arity=call.arity,
                    role=role,
                )
            if role not in registration.approved_for:
                raise UnconfirmedArity(
                    f"role {role!r} may not call {call.name}/{call.arity}",
                    name=call.name,
                    arity=call.arity,
                    role=role,
                    approved_for=list(registration.approved_for),
                )
            if not registration.is_confirmed:
                raise UnconfirmedImplementation(
                    f"{call.name}/{call.arity} runs an unconfirmed replacement",
                    name=call.name,
                    arity=call.arity,
                    role=role,
                    approved_impl_id=registration.approved_impl_id,
                    live_impl_id=registration.impl_id,
                )

    def run_query(
        self, sql: str, role: str, params: tuple[Any, ...] | list[Any] = ()
    ) -> list[dict[str, Any]]:
        """Authorize then execute; raise an identifiable gate error if denied."""
        self.check_sql(sql, role)
        previous_role = self._active_role
        self._active_role = role
        try:
            cursor = self.conn.execute(sql, tuple(params))
            columns = [item[0] for item in cursor.description] if cursor.description else []
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
        finally:
            self._active_role = previous_role

    def evaluate(
        self, sql: str, role: str, params: tuple[Any, ...] | list[Any] = ()
    ) -> QueryOutcome:
        """Return a structured outcome instead of raising on a denial."""
        try:
            rows = tuple(self.run_query(sql, role, params))
        except (UnregisteredFunction, UnconfirmedArity, UnconfirmedImplementation) as exc:
            return QueryOutcome(
                allowed=False,
                role=role,
                sql=sql,
                error_code=exc.code,
                message=exc.message,
            )
        return QueryOutcome(allowed=True, role=role, sql=sql, rows=rows)

    def executed_impl_ids(self, role: str) -> list[str]:
        return [item["impl_id"] for item in self.execution_log if item["role"] == role]


# ---------------------------------------------------------------------------
# Legacy functional API, retained unchanged for existing callers.
# ---------------------------------------------------------------------------


def register_approved_functions(
    conn: sqlite3.Connection, ledger: ApprovalLedger
) -> FunctionGateway:
    """Legacy entry point: build a gateway and register its functions."""
    gateway = FunctionGateway(conn, ledger)
    gateway.register_all()
    return gateway


def run_approved_query(
    gateway: FunctionGateway, sql: str, role: str
) -> list[dict[str, Any]]:
    """Legacy entry point: run an already-authorized report query."""
    return gateway.run_query(sql, role)
