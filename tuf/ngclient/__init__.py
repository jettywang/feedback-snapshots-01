# Copyright 2021-2025, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""TUF client public API."""

from tuf.api.metadata import TargetFile
from tuf.ngclient.audit import (
    AuditEntry,
    AuditFetcher,
    FetchError,
    FetchRecord,
    FetchStage,
    FetchTracker,
    InMemoryFetcher,
)
from tuf.ngclient.config import UpdaterConfig
from tuf.ngclient.fetcher import FetcherInterface
from tuf.ngclient.updater import Updater
from tuf.ngclient.urllib3_fetcher import Urllib3Fetcher

__all__ = [  # noqa: PLE0604
    AuditEntry.__name__,
    AuditFetcher.__name__,
    FetcherInterface.__name__,
    FetchError.__name__,
    FetchRecord.__name__,
    FetchStage.__name__,
    FetchTracker.__name__,
    InMemoryFetcher.__name__,
    TargetFile.__name__,
    Updater.__name__,
    UpdaterConfig.__name__,
    Urllib3Fetcher.__name__,
]
