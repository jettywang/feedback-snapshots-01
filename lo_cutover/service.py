"""Online large-object cutover service.

The service models the Psycopg attachment service from the exercise and solves
the two failure modes in the prompt at their root:

1. **Per-database OID ownership.**  A large-object OID is only meaningful
   inside the PostgreSQL cluster that allocated it.  Old and new clusters
   independently allocate the same numeric OIDs for different bytes.  The
   service therefore never copies a source OID into the target business row:
   migration streams the bytes and allocates a *fresh* target OID via
   ``lo_create(0)``, records the credential -> local OID mapping in each
   cluster's own ``lo_attachments`` table, and verifies SHA-256/length before
   publishing the target row.

2. **Atomic completion of segmented uploads.**  ``lo_create``, every
   ``lowrite`` chunk and the business-table insert happen in one psycopg
   transaction.  A cancelled or abandoned upload rolls the large object and
   the session/registry rows back together (PostgreSQL removes the catalog
   rows of a rolled-back large object), so a half piece is never visible to a
   downloader and leaves no reference behind.

Routing across the live cutover is credential-based and generation-aware:
a credential always resolves to a *committed* row in one of the two clusters
using that cluster's own OID.  After the gate flips to ``new``, a credential
not yet migrated is safely served from the old cluster (fallback) instead of
being interpreted through the colliding numeric OID on the new cluster.
"""

from __future__ import annotations

from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
import hashlib
import uuid
from typing import Any, Iterator, Mapping

import psycopg

from . import storage
from .config import ClusterConfig, coerce_config
from .content import DEFAULT_CHUNK, as_chunk_iter
from .errors import CredentialUnavailable, DigestMismatch, UploadCancelled
from .schema import ensure_schema


def new_credential() -> str:
    return "att_" + uuid.uuid4().hex


def new_upload_id() -> str:
    return "up_" + uuid.uuid4().hex


@dataclass(frozen=True)
class AttachmentRecord:
    credential: str
    oid: int
    sha256: str
    length: int
    cluster: str

    @classmethod
    def from_row(cls, row: tuple[Any, ...], cluster: str) -> "AttachmentRecord":
        # SELECT credential, content_sha256, content_len, oid ...
        return cls(
            credential=str(row[0]),
            sha256=str(row[1]),
            length=int(row[2]),
            oid=int(row[3]),
            cluster=cluster,
        )


@dataclass(frozen=True)
class GateState:
    authority: str  # "old" | "new"
    epoch: int
    seen: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True)
class Locator:
    cfg: ClusterConfig
    attachment: AttachmentRecord
    route: str  # "authority" | "fallback"


@dataclass(frozen=True)
class MigrationResult:
    credential: str
    old_oid: int
    new_oid: int
    status: str  # "copied" | "already"


@dataclass
class MigrationBatch:
    copied: int = 0
    skipped: int = 0
    failed: int = 0
    errors: list[tuple[str, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.failed == 0


@dataclass
class ClusterAudit:
    role: str
    attachment_rows: int = 0
    metadata_objects: int = 0
    orphan_references: list[dict[str, Any]] = field(default_factory=list)
    digest_mismatches: list[dict[str, Any]] = field(default_factory=list)
    unreferenced_objects: list[int] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.orphan_references and not self.digest_mismatches


@dataclass
class AuditReport:
    clusters: dict[str, ClusterAudit] = field(default_factory=dict)
    map_errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.clusters) and all(c.ok for c in self.clusters.values()) and not self.map_errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "clusters": {
                role: {
                    "attachment_rows": c.attachment_rows,
                    "metadata_objects": c.metadata_objects,
                    "orphan_references": c.orphan_references,
                    "digest_mismatches": c.digest_mismatches,
                    "unreferenced_objects": c.unreferenced_objects,
                }
                for role, c in self.clusters.items()
            },
            "map_errors": self.map_errors,
        }


class UploadHandle:
    """An open segmented upload whose transaction stays open until commit/cancel.

    The caller writes bounded chunks with :meth:`write`; :meth:`commit`
    atomically publishes the large object and the credential row, while
    :meth:`cancel` rolls the whole transaction back (the half object vanishes).
    The handle also works as a context manager::

        with service.begin_upload() as up:
            up.write(chunk)
        # clean exit -> commit; exception -> cancel
    """

    def __init__(self, service: "AttachmentCutover", cfg: ClusterConfig,
                 credential: str, upload_id: str, conn: psycopg.Connection):
        self._service = service
        self._cfg = cfg
        self._conn = conn
        self.credential = credential
        self.upload_id = upload_id
        self._tx = conn.transaction()
        self._tx.__enter__()
        self._oid = storage.create_large_object(conn)
        self._fd = storage.open_large_object(conn, self._oid, write=True)
        self._digest = hashlib.sha256()
        self._length = 0
        self._chunks = 0
        self._closed = False
        self._tx_finished = False
        conn.execute(
            "INSERT INTO lo_upload_sessions (upload_id, credential, oid, state) "
            "VALUES (%s, %s, %s, 'uploading')",
            (upload_id, credential, self._oid),
        )

    @property
    def oid(self) -> int:
        return self._oid

    @property
    def bytes_written(self) -> int:
        return self._length

    @property
    def closed(self) -> bool:
        return self._closed

    def write(self, data: bytes) -> int:
        if self._closed:
            raise RuntimeError("upload handle is closed")
        chunk = bytes(data)
        written = storage.write_chunk(self._conn, self._fd, chunk)
        self._digest.update(chunk)
        self._length += len(chunk)
        self._chunks += 1
        self._conn.execute(
            "UPDATE lo_upload_sessions SET chunks = %s, bytes_written = %s, "
            "updated_at = now() WHERE upload_id = %s",
            (self._chunks, self._length, self.upload_id),
        )
        return written

    def _finish_tx(self, exc: BaseException | None) -> None:
        if self._tx_finished:
            return
        self._tx_finished = True
        if exc is None:
            self._tx.__exit__(None, None, None)
        else:
            self._tx.__exit__(type(exc), exc, exc.__traceback__)

    def _close_conn(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._conn.close()
        except psycopg.Error:
            pass

    def commit(self) -> AttachmentRecord:
        if self._closed:
            raise RuntimeError("upload handle already closed")
        try:
            storage.close_large_object(self._conn, self._fd)
            digest = self._digest.hexdigest()
            self._conn.execute(
                "INSERT INTO lo_attachments "
                "(credential, content_sha256, content_len, oid, cluster, state) "
                "VALUES (%s, %s, %s, %s, %s, 'complete')",
                (self.credential, digest, self._length, self._oid, self._cfg.role),
            )
            self._conn.execute(
                "UPDATE lo_upload_sessions SET state = 'complete', updated_at = now() "
                "WHERE upload_id = %s",
                (self.upload_id,),
            )
            record = AttachmentRecord(
                credential=self.credential, oid=self._oid, sha256=digest,
                length=self._length, cluster=self._cfg.role,
            )
            self._finish_tx(None)
            return record
        except BaseException:
            if not self._tx_finished:
                self._finish_tx(RuntimeError("commit failed"))
            raise
        finally:
            self._close_conn()

    def cancel(self, reason: BaseException | None = None) -> None:
        if self._closed:
            return
        exc = reason or UploadCancelled(self.credential, self.upload_id)
        try:
            self._finish_tx(exc)
        finally:
            self._close_conn()

    def __enter__(self) -> "UploadHandle":
        return self

    def __exit__(self, exc_type: type[BaseException] | None,
                 exc: BaseException | None, tb: Any) -> None:
        if self._closed:
            return
        if exc_type is None:
            self.commit()
        else:
            self.cancel(exc)


class DownloadStream:
    """Iterable of chunks for one resolved credential download."""

    def __init__(self, locator: Locator, chunks: Iterator[bytes]):
        self.locator = locator
        self.credential = locator.attachment.credential
        self.route = locator.route
        self._chunks = chunks
        self._digest = hashlib.sha256()
        self.length = 0

    def __iter__(self) -> Iterator[bytes]:
        for chunk in self._chunks:
            self._digest.update(chunk)
            self.length += len(chunk)
            yield chunk

    def digest(self) -> tuple[str, int]:
        return self._digest.hexdigest(), self.length


class AttachmentCutover:
    """Facade used by upload/download workers, the migrator and the reviewer."""

    def __init__(
        self,
        old: ClusterConfig | Mapping[str, Any] | str | None = None,
        new: ClusterConfig | Mapping[str, Any] | str | None = None,
        *,
        chunk_size: int = DEFAULT_CHUNK,
    ):
        self.old = coerce_config("old", old)
        self.new = coerce_config("new", new)
        self.chunk_size = int(chunk_size)

    # ------------------------------------------------------------------ schema

    def ensure_schema(self) -> None:
        for cfg in (self.old, self.new):
            with cfg.connection() as conn:
                ensure_schema(conn)

    # ------------------------------------------------------------------- gate

    def gate(self) -> GateState:
        """Read the cutover gate from both clusters; highest epoch wins."""
        seen: list[tuple[str, int]] = []
        for cfg in (self.old, self.new):
            try:
                with cfg.connection() as conn:
                    row = conn.execute(
                        "SELECT authority, epoch FROM lo_cutover_gate WHERE id = 1"
                    ).fetchone()
            except psycopg.Error:
                continue
            if row is not None:
                seen.append((str(row[0]), int(row[1])))
        if not seen:
            raise RuntimeError("cutover gate is missing; call ensure_schema() first")
        authority, epoch = max(seen, key=lambda item: item[1])
        return GateState(authority=authority, epoch=epoch, seen=tuple(seen))

    def _set_gate(self, authority: str, epoch: int) -> None:
        for cfg in (self.old, self.new):
            with cfg.connection() as conn:
                with conn.transaction():
                    conn.execute(
                        "INSERT INTO lo_cutover_gate (id, authority, epoch, updated_at) "
                        "VALUES (1, %s, %s, now()) "
                        "ON CONFLICT (id) DO UPDATE SET authority = EXCLUDED.authority, "
                        "epoch = EXCLUDED.epoch, updated_at = now()",
                        (authority, epoch),
                    )

    def cutover(self) -> int:
        """Flip the authoritative cluster to ``new``; return the new epoch."""
        epoch = self.gate().epoch + 1
        self._set_gate("new", epoch)
        return epoch

    def rollback(self) -> int:
        """Flip the authoritative cluster back to ``old``; return the epoch."""
        epoch = self.gate().epoch + 1
        self._set_gate("old", epoch)
        return epoch

    def _target_role(self, cluster: str) -> str:
        if cluster in ("old", "new"):
            return cluster
        if cluster == "auto":
            return self.gate().authority
        raise ValueError(f"unknown cluster target {cluster!r}")

    # ----------------------------------------------------------------- upload

    def begin_upload(
        self,
        *,
        credential: str | None = None,
        cluster: str = "auto",
        upload_id: str | None = None,
    ) -> UploadHandle:
        """Open a transactional segmented upload handle (see :class:`UploadHandle`)."""
        role = self._target_role(cluster)
        cfg = self.old if role == "old" else self.new
        cred = credential or new_credential()
        uid = upload_id or new_upload_id()
        conn = psycopg.connect(**cfg.connect_kwargs())
        try:
            return UploadHandle(self, cfg, cred, uid, conn)
        except BaseException:
            with suppress(Exception):
                conn.close()
            raise

    def upload(
        self,
        data: Any,
        *,
        credential: str | None = None,
        cluster: str = "auto",
    ) -> AttachmentRecord:
        """Stream ``data`` (bytes / iterable of chunks / file-like) atomically.

        The whole object and its credential row commit in one transaction.
        """
        cred = credential or new_credential()
        role = self._target_role(cluster)
        handle = self.begin_upload(credential=cred, cluster=role)
        try:
            for chunk in as_chunk_iter(data, self.chunk_size):
                handle.write(chunk)
            return handle.commit()
        except BaseException:
            if not handle.closed:
                handle.cancel()
            raise

    def simulate_cancelled_upload(
        self,
        size: int = 1 << 20,
        *,
        chunks_before_cancel: int = 3,
        seed: int | None = None,
        cluster: str = "old",
    ) -> str:
        """Write part of a segmented object then abort; return its credential.

        The rollback removes the half large object and every registry row, so
        the returned credential is permanently unresolvable.
        """
        from .content import iter_pattern

        cred = new_credential()
        seed = (uuid.uuid4().int & 0xFFFFFFFFFFFFFFFF) if seed is None else seed
        handle = self.begin_upload(credential=cred, cluster=cluster)
        try:
            for index, chunk in enumerate(iter_pattern(seed, size, self.chunk_size)):
                handle.write(chunk)
                if index + 1 >= chunks_before_cancel:
                    raise UploadCancelled(cred, handle.upload_id)
        except UploadCancelled:
            handle.cancel()
            return cred
        # A complete stream is not the point of this helper; commit defensively.
        return handle.commit().credential

    # -------------------------------------------------------------- download

    def _get_attachment(self, cfg: ClusterConfig, credential: str) -> AttachmentRecord | None:
        with cfg.connection() as conn:
            row = conn.execute(
                "SELECT credential, content_sha256, content_len, oid "
                "FROM lo_attachments WHERE credential = %s AND state = 'complete'",
                (credential,),
            ).fetchone()
        return AttachmentRecord.from_row(row, cfg.role) if row else None

    def _has_upload_session(self, credential: str) -> bool:
        for cfg in (self.old, self.new):
            try:
                with cfg.connection() as conn:
                    row = conn.execute(
                        "SELECT 1 FROM lo_upload_sessions WHERE credential = %s "
                        "AND state = 'uploading' LIMIT 1",
                        (credential,),
                    ).fetchone()
                if row:
                    return True
            except psycopg.Error:
                continue
        return False

    def resolve(self, credential: str) -> Locator:
        """Resolve a credential to its committed local locator.

        Routing follows the gate authority; if the authoritative cluster does
        not yet hold the credential (late migration during the cutover drain),
        the source cluster is used as a safe fallback.  The OID used is always
        the one stored in the row of the cluster that actually contains the
        object.
        """
        gate = self.gate()
        primary = self.new if gate.authority == "new" else self.old
        secondary = self.old if primary is self.new else self.new

        record = self._get_attachment(primary, credential)
        if record is not None:
            return Locator(primary, record, "authority")
        record = self._get_attachment(secondary, credential)
        if record is not None:
            return Locator(secondary, record, "fallback")
        if self._has_upload_session(credential):
            raise CredentialUnavailable(credential, "incomplete",
                                        "segmented upload has not committed")
        raise CredentialUnavailable(credential, "not_found",
                                    "no committed attachment for credential")

    @contextmanager
    def download(self, credential: str, *, chunk_size: int | None = None) -> Iterator[DownloadStream]:
        """Stream a credential's original bytes in bounded chunks.

        Usage::

            with service.download(cred) as stream:
                for chunk in stream:
                    hasher.update(chunk)
            sha, length = stream.digest()
        """
        locator = self.resolve(credential)
        size = chunk_size or self.chunk_size
        with locator.cfg.connection() as conn:
            with conn.transaction():
                chunks = storage.iter_object(conn, locator.attachment.oid, size)
                stream = DownloadStream(locator, chunks)
                try:
                    yield stream
                finally:
                    chunks.close()

    def verify_credential(self, credential: str) -> AttachmentRecord:
        """Stream the credential end-to-end and assert digest/length match."""
        with self.download(credential) as stream:
            for _chunk in stream:
                pass
        sha, length = stream.digest()
        record = stream.locator.attachment
        if sha != record.sha256 or length != record.length:
            raise DigestMismatch(
                credential, record.sha256, sha, record.length, length,
                where=f"{record.cluster}:oid={record.oid}",
            )
        return record

    # -------------------------------------------------------------- migration

    @staticmethod
    def _source_chunks(conn: psycopg.Connection, descriptor: int, chunk_size: int) -> Iterator[bytes]:
        while True:
            chunk = storage.read_chunk(conn, descriptor, chunk_size)
            if not chunk:
                break
            yield chunk

    def migrate_credential(self, credential: str, *, verify: bool = True) -> MigrationResult:
        """Copy one complete OLD attachment to NEW with a fresh target OID.

        The target large object, credential row and migration map commit in a
        single NEW transaction; the source is only read.  Any failure rolls
        the target copy back so a retry starts clean.
        """
        with self.old.connection() as src, self.new.connection() as dst:
            with src.transaction():
                src_row = src.execute(
                    "SELECT credential, content_sha256, content_len, oid "
                    "FROM lo_attachments WHERE credential = %s AND state = 'complete'",
                    (credential,),
                ).fetchone()
                if src_row is None:
                    raise CredentialUnavailable(credential, "not_found",
                                                "no complete source attachment")
                cred, src_sha, src_len, src_oid = (
                    str(src_row[0]), str(src_row[1]), int(src_row[2]), int(src_row[3])
                )
                src_fd = storage.open_large_object(src, src_oid, write=False)
                try:
                    with dst.transaction():
                        # Serialize concurrent migrators (including independent
                        # processes) on the same credential so two copies can
                        # never allocate two target LOs for one credential.
                        dst.execute(
                            "SELECT pg_advisory_xact_lock(9001, hashtext(%s))", (cred,)
                        )
                        existing = dst.execute(
                            "SELECT content_sha256, content_len, oid "
                            "FROM lo_attachments WHERE credential = %s",
                            (cred,),
                        ).fetchone()
                        if existing is not None and str(existing[0]) == src_sha \
                                and int(existing[1]) == src_len:
                            dst.execute(
                                "INSERT INTO lo_migration_map "
                                "(credential, old_oid, new_oid, content_sha256, content_len, status, verified_at) "
                                "VALUES (%s, %s, %s, %s, %s, 'verified', now()) "
                                "ON CONFLICT (credential) DO UPDATE SET status = 'verified', "
                                "verified_at = now()",
                                (cred, src_oid, int(existing[2]), src_sha, src_len),
                            )
                            return MigrationResult(cred, src_oid, int(existing[2]), "already")

                        new_oid, sha, length = storage.write_stream(
                            dst,
                            self._source_chunks(src, src_fd, self.chunk_size),
                            chunk_size=self.chunk_size,
                        )
                        if sha != src_sha or length != src_len:
                            raise DigestMismatch(cred, src_sha, sha, src_len, length,
                                                where="migration write")
                        if verify:
                            rb_sha, rb_len = storage.digest_object(dst, new_oid, self.chunk_size)
                            if rb_sha != src_sha or rb_len != src_len:
                                raise DigestMismatch(cred, src_sha, rb_sha, src_len, rb_len,
                                                     where=f"new:oid={new_oid} readback")
                        dst.execute(
                            "INSERT INTO lo_attachments "
                            "(credential, content_sha256, content_len, oid, cluster, state) "
                            "VALUES (%s, %s, %s, %s, 'new', 'complete') "
                            "ON CONFLICT (credential) DO UPDATE SET "
                            "content_sha256 = EXCLUDED.content_sha256, "
                            "content_len = EXCLUDED.content_len, oid = EXCLUDED.oid, "
                            "cluster = 'new', state = 'complete', updated_at = now()",
                            (cred, sha, length, new_oid),
                        )
                        dst.execute(
                            "INSERT INTO lo_migration_map "
                            "(credential, old_oid, new_oid, content_sha256, content_len, status, verified_at) "
                            "VALUES (%s, %s, %s, %s, %s, 'verified', now()) "
                            "ON CONFLICT (credential) DO UPDATE SET "
                            "old_oid = EXCLUDED.old_oid, new_oid = EXCLUDED.new_oid, "
                            "content_sha256 = EXCLUDED.content_sha256, "
                            "content_len = EXCLUDED.content_len, status = 'verified', "
                            "verified_at = now()",
                            (cred, src_oid, new_oid, sha, length),
                        )
                        return MigrationResult(cred, src_oid, new_oid, "copied")
                finally:
                    try:
                        storage.close_large_object(src, src_fd)
                    except psycopg.Error:
                        pass

    def migrate_all(self, *, limit: int | None = None) -> MigrationBatch:
        """Migrate every committed OLD credential not yet handled (idempotent)."""
        batch = MigrationBatch()
        with self.old.connection() as src:
            rows = src.execute(
                "SELECT credential FROM lo_attachments WHERE state = 'complete' "
                "ORDER BY created_at, credential"
            ).fetchall()
        credentials = [str(row[0]) for row in rows]
        if limit is not None:
            credentials = credentials[:limit]
        for credential in credentials:
            try:
                result = self.migrate_credential(credential)
                if result.status == "already":
                    batch.skipped += 1
                else:
                    batch.copied += 1
            except Exception as exc:  # retry on the next migration tick
                batch.failed += 1
                batch.errors.append((credential, f"{type(exc).__name__}: {exc}"))
        return batch

    # ------------------------------------------------------------------ audit

    def audit_cluster(self, cfg: ClusterConfig) -> ClusterAudit:
        report = ClusterAudit(role=cfg.role)
        with cfg.connection() as conn:
            with conn.transaction():
                report.metadata_objects = int(
                    conn.execute("SELECT count(*) FROM pg_largeobject_metadata").fetchone()[0]
                )
                orphans = conn.execute(
                    "SELECT a.credential, a.oid FROM lo_attachments a "
                    "LEFT JOIN pg_largeobject_metadata m ON m.oid = a.oid "
                    "WHERE m.oid IS NULL ORDER BY a.credential"
                ).fetchall()
                report.orphan_references = [
                    {"credential": str(r[0]), "oid": int(r[1])} for r in orphans
                ]
                rows = conn.execute(
                    "SELECT credential, content_sha256, content_len, oid "
                    "FROM lo_attachments WHERE state = 'complete' ORDER BY credential"
                ).fetchall()
                report.attachment_rows = len(rows)
                referenced: set[int] = set()
                for cred, sha, length, oid in rows:
                    oid_int = int(oid)
                    referenced.add(oid_int)
                    try:
                        actual_sha, actual_len = storage.digest_object(
                            conn, oid_int, self.chunk_size
                        )
                    except psycopg.Error as exc:
                        report.digest_mismatches.append({
                            "credential": str(cred), "oid": oid_int, "error": str(exc),
                        })
                        continue
                    if actual_sha != str(sha) or actual_len != int(length):
                        report.digest_mismatches.append({
                            "credential": str(cred), "oid": oid_int,
                            "expected_sha": str(sha), "actual_sha": actual_sha,
                            "expected_len": int(length), "actual_len": actual_len,
                        })
                meta_oids = {
                    int(r[0])
                    for r in conn.execute("SELECT oid FROM pg_largeobject_metadata").fetchall()
                }
                report.unreferenced_objects = sorted(meta_oids - referenced)
        return report

    def audit(self) -> AuditReport:
        report = AuditReport()
        report.clusters["old"] = self.audit_cluster(self.old)
        report.clusters["new"] = self.audit_cluster(self.new)
        # Cross-cluster migration ledger consistency.
        with self.new.connection() as new_conn, self.old.connection() as old_conn:
            maps = new_conn.execute(
                "SELECT credential, old_oid, new_oid, content_sha256, content_len "
                "FROM lo_migration_map ORDER BY credential"
            ).fetchall()
            for cred, old_oid, new_oid, sha, length in maps:
                if not storage.object_exists(new_conn, int(new_oid)):
                    report.map_errors.append(f"{cred}: new_oid {new_oid} missing in NEW")
                if not storage.object_exists(old_conn, int(old_oid)):
                    report.map_errors.append(f"{cred}: old_oid {old_oid} missing in OLD")
                new_row = new_conn.execute(
                    "SELECT content_sha256, content_len, oid FROM lo_attachments WHERE credential=%s",
                    (cred,),
                ).fetchone()
                if new_row is None or str(new_row[0]) != str(sha) \
                        or int(new_row[1]) != int(length) or int(new_row[2]) != int(new_oid):
                    report.map_errors.append(f"{cred}: NEW business row disagrees with map")
        return report

    def object_digests(self, cfg: ClusterConfig) -> dict[int, tuple[str, int]]:
        """Ground-truth enumeration: every LO OID in a cluster -> (sha, len)."""
        result: dict[int, tuple[str, int]] = {}
        with cfg.connection() as conn:
            with conn.transaction():
                oids = [int(r[0]) for r in conn.execute(
                    "SELECT oid FROM pg_largeobject_metadata ORDER BY oid"
                ).fetchall()]
            for oid in oids:
                with conn.transaction():
                    result[oid] = storage.digest_object(conn, oid, self.chunk_size)
        return result

    def counts(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for cfg in (self.old, self.new):
            with cfg.connection() as conn:
                out[cfg.role] = {
                    "large_objects": int(conn.execute(
                        "SELECT count(*) FROM pg_largeobject_metadata").fetchone()[0]),
                    "attachments": int(conn.execute(
                        "SELECT count(*) FROM lo_attachments").fetchone()[0]),
                    "maps": int(conn.execute(
                        "SELECT count(*) FROM lo_migration_map").fetchone()[0]),
                    "sessions": int(conn.execute(
                        "SELECT count(*) FROM lo_upload_sessions").fetchone()[0]),
                }
        return out
