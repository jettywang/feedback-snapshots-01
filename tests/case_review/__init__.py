"""Case-review helpers for auditing SQLite unique indexes via sqlite-utils.

The package never modifies the reviewed database: every enforcement probe
runs inside a SAVEPOINT that is always released back (rolled back), whether
the probed INSERT is rejected by the constraint or not.
"""

from .audit import (
    DuplicateProbe,
    IndexEvidence,
    UniqueKeyPart,
    build_sample_database,
    collect_index_evidence,
    render_brief,
    render_full_report,
)

__all__ = [
    "DuplicateProbe",
    "IndexEvidence",
    "UniqueKeyPart",
    "build_sample_database",
    "collect_index_evidence",
    "render_brief",
    "render_full_report",
]
