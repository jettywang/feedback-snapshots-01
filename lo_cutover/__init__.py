"""Online cross-database large-object migration with OID ownership protection.

The package implements the attachment service for exercise
FB-20261209-SS-T08 ("在线换库时保护大对象本地编号归属"):

* credentials are stable logical handles, never portable OID numbers;
* uploads are streaming and transactional, so cancelled halves roll back;
* migration copies bytes to fresh target OIDs and verifies digests;
* cutover/rollback flip a persisted gate; downloads use authority routing
  with a safe same-cluster fallback;
* audit reconciles business references, object lists and stream digests;
* RSS and latency benchmarks enforce the 16 MiB / 8 MiB / P99 budgets.

Typical probe usage against the laboratory environment (``LAB_OLD_*`` /
``LAB_NEW_*`` are provided by ``.feedback/lab.py`` or the local dual-PG
harness)::

    from lo_cutover import AttachmentCutover
    svc = AttachmentCutover()          # reads LAB_* environment
    svc.ensure_schema()
    record = svc.upload(chunks, cluster="old")
    with svc.download(record.credential) as stream:
        hasher.update(b"".join(stream))
    epoch = svc.cutover()
    svc.migrate_all()
    report = svc.audit()
    assert report.ok

Run the full acceptance scenario with::

    python -m lo_cutover.acceptance all
"""

from __future__ import annotations

from .config import ClusterConfig, coerce_config, env_cluster, env_configs
from .errors import (
    CredentialUnavailable,
    DigestMismatch,
    LoCutoverError,
    UploadCancelled,
)
from .metrics import RssSampler, percentile
from .service import (
    AttachmentCutover,
    AttachmentRecord,
    AuditReport,
    ClusterAudit,
    DownloadStream,
    GateState,
    Locator,
    MigrationBatch,
    MigrationResult,
    UploadHandle,
    new_credential,
    new_upload_id,
)
from .workers import (
    CredentialRegistry,
    WorkerStats,
    cancel_chaos_loop,
    download_loop,
    migration_loop,
    stop_threads,
    upload_loop,
)

__all__ = [
    "AttachmentCutover",
    "AttachmentRecord",
    "AuditReport",
    "ClusterAudit",
    "ClusterConfig",
    "CredentialRegistry",
    "CredentialUnavailable",
    "DigestMismatch",
    "DownloadStream",
    "GateState",
    "LoCutoverError",
    "Locator",
    "MigrationBatch",
    "MigrationResult",
    "RssSampler",
    "UploadCancelled",
    "UploadHandle",
    "WorkerStats",
    "cancel_chaos_loop",
    "coerce_config",
    "download_loop",
    "env_cluster",
    "env_configs",
    "migration_loop",
    "new_credential",
    "new_upload_id",
    "percentile",
    "stop_threads",
    "upload_loop",
]

__version__ = "1.0.0"
