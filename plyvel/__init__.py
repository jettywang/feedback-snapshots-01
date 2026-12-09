"""
Plyvel, a fast and feature-rich Python interface to LevelDB.
"""

# Only import the symbols that are part of the public API
from ._plyvel import (  # noqa
    __leveldb_version__,
    DB,
    repair_db,
    destroy_db,
    Error,
    IOError,
    CorruptionError,
    IteratorInvalidError,
)

from ._version import __version__  # noqa

# Durable, idempotent batch confirmation protocol built on top of LevelDB.
from .taskstore import (  # noqa
    CommitResult,
    Record,
    RecoveryReport,
    RequestCancelledError,
    RequestReceipt,
    TaskSnapshot,
    TaskState,
    TaskStore,
    TaskStoreError,
    TaskTransaction,
    open_store,
    recover_path,
)
