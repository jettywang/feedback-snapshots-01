"""archive_budget_lab: two-budget comparison lab for segmented MessagePack archives.

Reproducible entry point:

    .venv/bin/python -m archive_budget_lab.verify

The lab generates a deterministic corpus (one legal 8 MiB value, several
short-record batches, two length-anomaly samples plus an absurd-declaration
probe), runs the two stock unpack entry points (``unpackb`` one-shot and
``Unpacker`` streaming) on both C and pure-Python backends, and compares them
with the aligned :class:`~archive_budget_lab.receiver.BudgetedArchiveReader`.
All numbers land in ``archive_budget_lab/evidence/``.
"""

from .policy import (
    DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_MAX_VALUE_BYTES,
    LEGAL_LARGE_BYTES,
    ArchiveBudgetError,
    ArchiveLimits,
    ArchiveTruncated,
    InputBufferBudgetExceeded,
    RecordValueTooLarge,
)
from .receiver import BudgetedArchiveReader, FeedRunResult, run_feed_schedule

__all__ = [
    "ArchiveBudgetError",
    "ArchiveLimits",
    "ArchiveTruncated",
    "BudgetedArchiveReader",
    "FeedRunResult",
    "InputBufferBudgetExceeded",
    "RecordValueTooLarge",
    "DEFAULT_MAX_INPUT_BYTES",
    "DEFAULT_MAX_VALUE_BYTES",
    "LEGAL_LARGE_BYTES",
    "run_feed_schedule",
]
