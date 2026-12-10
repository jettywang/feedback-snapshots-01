# Copyright Amethyst Reese
# Licensed under the MIT license

"""asyncio bridge to the standard sqlite3 module"""

from sqlite3 import (  # pylint: disable=redefined-builtin
    DatabaseError,
    Error,
    IntegrityError,
    NotSupportedError,
    OperationalError,
    paramstyle,
    ProgrammingError,
    register_adapter,
    register_converter,
    Row,
    sqlite_version,
    sqlite_version_info,
    Warning,
)

__author__ = "Amethyst Reese"
from .__version__ import __version__
from .core import CommitOutcome, CommitState, connect, Connection, Cursor
from .outcomes import (
    OutcomeLedger,
    Reconciliation,
    TxReceipt,
    TxState,
    TransactionLedger,
    WriteHandle,
    connect_ledger,
    reconcile_path,
)

__all__ = [
    "__version__",
    "paramstyle",
    "register_adapter",
    "register_converter",
    "sqlite_version",
    "sqlite_version_info",
    "connect",
    "Connection",
    "Cursor",
    "Row",
    "Warning",
    "Error",
    "DatabaseError",
    "IntegrityError",
    "ProgrammingError",
    "OperationalError",
    "NotSupportedError",
    "CommitState",
    "CommitOutcome",
    "TxState",
    "TxReceipt",
    "Reconciliation",
    "WriteHandle",
    "OutcomeLedger",
    "TransactionLedger",
    "connect_ledger",
    "reconcile_path",
]
