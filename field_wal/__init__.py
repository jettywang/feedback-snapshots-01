"""Per-database trustworthy WAL switch receipts and a crash/busy drill.

The operations layer wraps sqlite-utils' ``Database.enable_wal()``.  The
upstream call issues ``PRAGMA journal_mode=wal`` but does not inspect the
value SQLite actually returns; under a long read transaction the pragma can
raise ``database is locked`` or return the previous mode.  This package adds:

* a durable, atomically-written per-database receipt that is only confirmed
  after an independent fresh-connection ``PRAGMA journal_mode`` readback
  plus the SQLite header format-version check;
* crash-safe reconciliation (a switch that reached the database but whose
  receipt was never written is completed on retry without re-doing work);
* a deterministic two-site drill that reproduces the busy site, the
  crash-before-receipt site, a concurrent independent write against a held
  old snapshot, and an independent reopen/verification pass including the
  200 ms small-read latency gate.
"""

__version__ = "1.0.0"
