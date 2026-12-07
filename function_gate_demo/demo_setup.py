from __future__ import annotations

import os
import sqlite3
import tempfile

from .functions import normalize_v1, tax_two_arg, tax_v1, tax_v2
from .gateway import FunctionGateway
from .ledger import AUDITOR, RESTRICTED, ApprovalLedger, ReplacementRecord


def build_ledger() -> ApprovalLedger:
    """Assemble the managed functions used by the controlled demo."""
    ledger = ApprovalLedger()
    ledger.register(
        name="tax",
        arity=1,
        function=tax_v1,
        impl_id="tax_v1",
        approved_for=(RESTRICTED, AUDITOR),
    )
    ledger.register(
        name="tax",
        arity=2,
        function=tax_two_arg,
        impl_id="tax_two_arg_v1",
        approved_for=(AUDITOR,),
    )
    ledger.register(
        name="normalize",
        arity=1,
        function=normalize_v1,
        impl_id="normalize_v1",
        approved_for=(RESTRICTED, AUDITOR),
    )
    return ledger


def apply_unconfirmed_replacement(ledger: ApprovalLedger) -> ReplacementRecord:
    """Maintenance swaps ``tax(1)`` for v2 but does not approve it yet."""
    return ledger.replace_implementation(
        name="tax",
        arity=1,
        new_impl_id="tax_v2",
        new_function=tax_v2,
        reason="apply minimum-charge floor",
    )


def open_temp_database() -> tuple[sqlite3.Connection, str]:
    """Create a local, temporary file-backed database with demo rows."""
    fd, path = tempfile.mkstemp(prefix="function-gate-", suffix=".db")
    os.close(fd)
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE sales (id INTEGER PRIMARY KEY, gross REAL)")
    conn.executemany(
        "INSERT INTO sales (id, gross) VALUES (?, ?)",
        [(1, 250.0), (2, 5.0), (3, 120.0)],
    )
    conn.commit()
    return conn, path


def build_gateway(conn: sqlite3.Connection, ledger: ApprovalLedger) -> FunctionGateway:
    gateway = FunctionGateway(conn, ledger)
    gateway.register_all()
    return gateway
