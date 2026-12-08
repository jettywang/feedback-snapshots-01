"""Generation-aware WAL handoff recovery for APSW/SQLite.

This package implements the maintenance-service recovery described in
SS-261208-W18.  A service keeps two database *generations* under one logical
path.  When a handoff swaps only the main file and the process dies before
the sidecar (``-wal``/``-shm``) handoff, stock SQLite pairs the new main file
with the previous generation's WAL because the on-disk format has no
generation token binding a main file to its sidecars.  That produces a silent
mixed view: same-numbered pages are read from the wrong generation's WAL and
the logical digest no longer matches.

The package provides:

* :mod:`generation_recovery.identity` -- page/WAL header parsing, real file
  object identity (``st_dev``/``st_ino``), process fd audit and logical
  digests.
* :mod:`generation_recovery.router` -- an APSW :class:`apsw.VFS` that routes
  the main file and every sidecar of a pinned generation to that generation's
  own directory and records the real handles.
* :mod:`generation_recovery.service` -- the recovery coordinator that
  identifies generations, quarantines foreign sidecars and reinstalls the
  correct sidecar set.
* :mod:`generation_recovery.drill` -- the end-to-end drill that reproduces the
  incident and verifies every acceptance criterion.
"""

from .identity import (
    GenerationManifest,
    file_identity,
    logical_digest,
    read_main_header,
    read_wal_header,
    scan_process_regular_fds,
    sha256_file,
)
from .router import GenerationRouter, GenerationRoutingVFS, OpenRecord
from .service import (
    DrillFailure,
    GenerationMaintenanceService,
    RecoveryReport,
)

__all__ = [
    "GenerationManifest",
    "file_identity",
    "logical_digest",
    "read_main_header",
    "read_wal_header",
    "scan_process_regular_fds",
    "sha256_file",
    "GenerationRouter",
    "GenerationRoutingVFS",
    "OpenRecord",
    "DrillFailure",
    "GenerationMaintenanceService",
    "RecoveryReport",
]

__version__ = "1.0.0"
