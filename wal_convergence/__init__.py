"""WAL convergence verification harness for APSW.

The package exercises SQLite WAL checkpointing under a long-lived report
reader, two committing writers, an injected BUSY checkpoint, and a writer
process that crashes.  Every scenario emits machine-readable metrics so the
convergence behaviour can be verified step by step rather than asserted once.
"""

from __future__ import annotations

__all__ = ["workload", "metrics", "scenarios", "checks", "cli"]
