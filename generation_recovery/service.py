"""Generation-aware recovery coordinator for the APSW maintenance service.

The service layout under ``root`` is::

    root/
      live/app.db[,-wal,-shm]      # canonical path the service serves
      generations/<gid>/
          generation.json          # manifest with header/salt/sha/identity
          app.db[,-wal,-shm]       # authoritative complete generation set
      staging/app.db               # handoff staging (main file swap source)
      quarantine/<run-id>/         # sidecars detached from a wrong pairing

Recovery never deletes evidence: sidecars that belong to a different
generation are renamed into ``quarantine/`` and the identified generation's
own WAL is installed next to the canonical main file.  The historical reader
owned by the caller is never touched by this module.
"""

from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import apsw

from .identity import (
    GenerationManifest,
    file_identity,
    index_files_by_identity,
    logical_digest,
    match_open_fds,
    meta_value,
    now_unix,
    read_main_header,
    read_wal_header,
    scan_process_regular_fds,
    sha256_file,
)
from .router import GenerationRouter, GenerationRoutingVFS


class DrillFailure(RuntimeError):
    """Raised when a drill acceptance check fails."""


@dataclass
class RecoveryReport:
    root: str
    run_id: str
    elapsed_seconds: float
    canonical_main: dict[str, Any]
    canonical_wal: dict[str, Any] | None
    canonical_main_identity: dict[str, Any]
    main_gid: str | None
    main_identification: str | None
    sidecar_gid: str | None
    sidecar_identification: str | None
    page_size_match: bool
    pairing_consistent: bool
    actions: list[dict[str, Any]] = field(default_factory=list)
    recovered_digest: str | None = None
    recovered_row_count: int = 0
    recovered_tag: str | None = None
    expected_digest: str | None = None
    digest_matches: bool = False
    integrity_check: str | None = None
    quarantine_dir: str | None = None
    handoff_ledger: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "run_id": self.run_id,
            "elapsed_seconds": round(self.elapsed_seconds, 6),
            "canonical_main": self.canonical_main,
            "canonical_wal": self.canonical_wal,
            "canonical_main_identity": self.canonical_main_identity,
            "main_gid": self.main_gid,
            "main_identification": self.main_identification,
            "sidecar_gid": self.sidecar_gid,
            "sidecar_identification": self.sidecar_identification,
            "page_size_match": self.page_size_match,
            "pairing_consistent": self.pairing_consistent,
            "actions": self.actions,
            "recovered_digest": self.recovered_digest,
            "recovered_row_count": self.recovered_row_count,
            "recovered_tag": self.recovered_tag,
            "expected_digest": self.expected_digest,
            "digest_matches": self.digest_matches,
            "integrity_check": self.integrity_check,
            "quarantine_dir": self.quarantine_dir,
            "handoff_ledger": self.handoff_ledger,
        }


class GenerationMaintenanceService:
    """Owns the generation store, the routing VFS and crash recovery."""

    def __init__(self, root: str | os.PathLike[str], vfs_name: str | None = None) -> None:
        self.root = Path(root).resolve()
        self.live_dir = self.root / "live"
        self.generations_dir = self.root / "generations"
        self.staging_dir = self.root / "staging"
        self.quarantine_dir = self.root / "quarantine"
        for directory in (
            self.live_dir,
            self.generations_dir,
            self.staging_dir,
            self.quarantine_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

        self.router = GenerationRouter(self.root)
        self.vfs_name = vfs_name or f"genrecovery-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        self.vfs = GenerationRoutingVFS(self.router, self.vfs_name)

        self._holders: dict[str, apsw.Connection] = {}
        self._version_connections: list[apsw.Connection] = []
        self.recovered: apsw.Connection | None = None
        self._closed = False

    # ------------------------------------------------------------------ layout

    def generation_dir(self, gid: str) -> Path:
        return self.generations_dir / gid

    def manifest_path(self, gid: str) -> Path:
        return self.generation_dir(gid) / "generation.json"

    def handoff_ledger_path(self) -> Path:
        return self.root / "handoff" / "handoff.json"

    def read_handoff_ledger(self) -> dict[str, Any] | None:
        path = self.handoff_ledger_path()
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            return None

    def save_manifest(self, manifest: GenerationManifest) -> Path:
        path = self.manifest_path(manifest.gid)
        path.write_text(manifest.to_json())
        return path

    def load_manifests(self) -> dict[str, GenerationManifest]:
        manifests: dict[str, GenerationManifest] = {}
        if not self.generations_dir.exists():
            return manifests
        for manifest_file in sorted(self.generations_dir.glob("*/generation.json")):
            data = json.loads(manifest_file.read_text())
            manifest = GenerationManifest.from_dict(data)
            manifests[manifest.gid] = manifest
            self.router.register_generation(manifest.gid, manifest.generation_dir or manifest_file.parent)
        return manifests

    # ----------------------------------------------------------- generation IO

    def build_generation(
        self,
        gid: str,
        tag: str,
        seed: int,
        *,
        row_count: int,
        payload_size: int = 3800,
        page_size: int = 4096,
        keep_holder: bool = True,
    ) -> GenerationManifest:
        """Create a complete WAL generation with exactly one data commit.

        The bulk insert of ``row_count`` rows runs in a single transaction, so
        the generation has exactly one committed data transaction.  Auto
        checkpoint is disabled so the committed frames stay in the generation
        WAL (the state a handoff is supposed to carry over).
        """
        gdir = self.generation_dir(gid)
        gdir.mkdir(parents=True, exist_ok=True)
        db_path = gdir / "app.db"
        if db_path.exists():
            raise FileExistsError(f"generation already exists: {db_path}")

        connection = apsw.Connection(str(db_path))
        connection.execute(f"pragma page_size={int(page_size)}")
        mode = connection.execute("pragma journal_mode=wal").fetchone()[0]
        if mode.lower() != "wal":
            raise RuntimeError(f"could not enable WAL for {gid}: journal_mode={mode!r}")
        connection.execute("pragma wal_autocheckpoint=0")
        connection.execute("pragma synchronous=NORMAL")
        connection.execute("create table kv(" "id integer primary key, gen text not null, data blob not null)")
        connection.execute("create table meta(k text primary key, v text not null)")
        connection.execute("insert into meta(k,v) values('generation',?)", (gid,))
        connection.execute("insert into meta(k,v) values('gen_tag',?)", (tag,))
        connection.execute("insert into meta(k,v) values('page_size',?)", (str(page_size),))
        connection.execute("insert into meta(k,v) values('seed',?)", (str(seed),))
        # Bake schema and generation-specific meta into the MAIN file and reset
        # the WAL.  Each generation's main then carries a distinct fingerprint
        # (different tag/seed/page size) instead of being an identical header
        # shell, while the bulk data commit below stays in the generation WAL.
        checkpoint_result = connection.execute("pragma wal_checkpoint(TRUNCATE)").fetchone()
        self._last_checkpoint = checkpoint_result

        pattern = hashlib_sha256_pattern(gid, seed, payload_size)
        connection.execute("begin")
        for row_id in range(row_count):
            payload = bytearray(pattern)
            # Per-row, per-generation variation in the first bytes so same
            # page numbers carry visibly different content across gens.
            payload[0:8] = (row_id & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
            payload[8:16] = (seed & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
            connection.execute(
                "insert into kv(id, gen, data) values(?,?,?)",
                (row_id, tag, bytes(payload)),
            )
        connection.execute("insert into meta(k,v) values('rows',?)", (str(row_count),))
        connection.execute("commit")

        digest, kv_rows = logical_digest(connection)
        main_header = read_main_header(db_path)
        wal_header = read_wal_header(gdir / "app.db-wal")
        files = {
            suffix.lstrip("-") or "main": file_identity(gdir / f"app.db{suffix}")
            for suffix in ("", "-wal", "-shm")
            if (gdir / f"app.db{suffix}").exists()
        }
        manifest = GenerationManifest(
            gid=gid,
            tag=tag,
            seed=seed,
            created_at_unix=now_unix(),
            page_size=page_size,
            row_count=row_count,
            payload_size=payload_size,
            digest=digest,
            kv_rows=kv_rows,
            main_header=main_header,
            wal_header=wal_header,
            main_sha256=sha256_file(db_path),
            wal_sha256=sha256_file(gdir / "app.db-wal") if (gdir / "app.db-wal").exists() else None,
            files=files,
            note="single bulk data commit; autocheckpoint disabled",
        )
        self.save_manifest(manifest)
        self.router.register_generation(gid, gdir)
        if keep_holder:
            # Keep the staging generation's WAL alive and un-checkpointed.
            self._holders[gid] = connection
        else:
            connection.close()
        return manifest

    def deploy_to_live(self, gid: str) -> list[dict[str, Any]]:
        """Hard-link a generation's complete file set onto the canonical path.

        Hard links make the deployed canonical files share real inodes with
        the preserved generation store, which the handle audit can verify.
        """
        gdir = self.generation_dir(gid)
        deployed: list[dict[str, Any]] = []
        for suffix in ("", "-wal", "-shm"):
            source = gdir / f"app.db{suffix}"
            destination = self.live_dir / f"app.db{suffix}"
            if not source.exists():
                continue
            if destination.exists() or destination.is_symlink():
                destination.unlink()
            os.link(source, destination)
            deployed.append(file_identity(destination))
        return deployed

    def stage_main_for_handoff(self, gid: str) -> Path:
        """Copy a generation main file into the handoff staging area."""
        source = self.generation_dir(gid) / "app.db"
        destination = self.staging_dir / "app.db"
        shutil.copyfile(source, destination)
        return destination

    # ------------------------------------------------------------- version I/O

    def open_version(self, gid: str, *, read_only: bool = True) -> apsw.Connection:
        """Open a consistent generation through the routing VFS."""
        self.router.register_generation(gid, self.generation_dir(gid))
        connection = self.vfs.open_connection(gid, read_only=read_only)
        self._version_connections.append(connection)
        return connection

    def audit_handles(self) -> dict[str, Any]:
        """Cross-check open process fds and VFS open records against files."""
        fd_map = scan_process_regular_fds()
        all_files = [path for path in self.root.rglob("*") if path.is_file()]
        identity_index = index_files_by_identity(all_files)
        fd_matches = match_open_fds(fd_map, identity_index)
        return {
            "process_regular_fd_count": len(fd_map),
            "open_fd_generation_matches": fd_matches,
            "vfs_open_identities": self.vfs.registry.identities(),
            "vfs_open_records": [
                {
                    "sequence": record.sequence,
                    "requested_name": record.requested_name,
                    "resolved_path": record.resolved_path,
                    "kind": record.kind,
                    "gid": record.gid,
                    "input_flags": record.input_flags,
                    "identity": record.identity,
                }
                for record in self.vfs.registry.records
            ],
        }

    # --------------------------------------------------------------- recovery

    def recover(self, run_id: str | None = None) -> RecoveryReport:
        """Detect generation collision and restore a consistent canonical set.

        The operation is metadata-first: it reads headers/salts and ``stat``
        identities, moves foreign sidecars to quarantine and copies the
        identified generation's own WAL into place.  It then opens the
        canonical database and verifies the logical digest.  No whole-database
        copy or rebuild is performed beyond the (one) WAL sidecar install.
        """
        started = time.monotonic()
        run_id = run_id or f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
        quarantine_dir = self.quarantine_dir / run_id
        quarantine_dir.mkdir(parents=True, exist_ok=True)

        live_main = self.live_dir / "app.db"
        live_wal = self.live_dir / "app.db-wal"
        live_shm = self.live_dir / "app.db-shm"
        if not live_main.exists():
            raise FileNotFoundError(f"canonical main database missing: {live_main}")

        actions: list[dict[str, Any]] = []
        manifests = self.load_manifests()
        handoff_ledger = self.read_handoff_ledger()

        canonical_main_header = read_main_header(live_main)
        canonical_main_sha = sha256_file(live_main)
        canonical_main_identity = file_identity(live_main)
        canonical_wal_header = read_wal_header(live_wal) if live_wal.exists() else None
        canonical_wal_identity = file_identity(live_wal) if live_wal.exists() else None

        # --- Identify the generation the canonical MAIN file belongs to.
        # Content hash is decisive when generations have distinct main files.
        # If several manifests share an identical main fingerprint (e.g. a
        # header-only shell), the incomplete handoff ledger supplies the intent.
        sha_matches = [gid for gid, manifest in manifests.items() if manifest.main_sha256 == canonical_main_sha]
        main_gid: str | None = None
        main_identification: str | None = None
        ledger_target = handoff_ledger.get("target_gid") if handoff_ledger else None
        if len(sha_matches) == 1:
            main_gid = sha_matches[0]
            main_identification = "main_sha256"
        elif len(sha_matches) > 1:
            if ledger_target in sha_matches:
                main_gid = ledger_target
                main_identification = "main_sha256+handoff_ledger"
            else:
                main_gid = sha_matches[0]
                main_identification = "main_sha256_tie_order"
        elif ledger_target in manifests:
            main_gid = ledger_target
            main_identification = "handoff_ledger"
        if main_gid is None:
            for gid, manifest in manifests.items():
                header = manifest.main_header
                if (
                    header.get("page_size") == canonical_main_header["page_size"]
                    and header.get("change_counter") == canonical_main_header["change_counter"]
                    and header.get("db_pages") == canonical_main_header["db_pages"]
                ):
                    main_gid = gid
                    main_identification = "main_header_fingerprint"
                    break

        # --- Identify the generation the canonical WAL sidecar belongs to.
        sidecar_gid: str | None = None
        sidecar_identification: str | None = None
        if canonical_wal_header and canonical_wal_header.get("present"):
            salt = tuple(canonical_wal_header["salt"])
            for gid, manifest in manifests.items():
                if manifest.wal_salt and tuple(manifest.wal_salt) == salt:
                    sidecar_gid = gid
                    sidecar_identification = "wal_salt"
                    break
        if sidecar_gid is None and canonical_wal_identity is not None:
            for gid, manifest in manifests.items():
                wal_file = manifest.files.get("wal")
                if wal_file and (wal_file["dev"], wal_file["ino"]) == (
                    canonical_wal_identity["dev"],
                    canonical_wal_identity["ino"],
                ):
                    sidecar_gid = gid
                    sidecar_identification = "wal_inode"
                    break
        if sidecar_gid is None and canonical_wal_header and canonical_wal_header.get("present"):
            wal_sha = sha256_file(live_wal)
            for gid, manifest in manifests.items():
                if manifest.wal_sha256 == wal_sha:
                    sidecar_gid = gid
                    sidecar_identification = "wal_sha256"
                    break

        page_size_match = True
        if canonical_wal_header and canonical_wal_header.get("present"):
            page_size_match = canonical_main_header["page_size"] == canonical_wal_header["page_size"]

        pairing_consistent = main_gid is not None and main_gid == sidecar_gid

        # --- Repair the canonical sidecar pairing.
        if pairing_consistent:
            actions.append(
                {
                    "action": "pairing_consistent",
                    "main_gid": main_gid,
                    "sidecar_gid": sidecar_gid,
                    "detail": "canonical main and WAL already belong to the same generation",
                }
            )
        else:
            foreign_tag = sidecar_gid or "unknown-generation"
            for suffix, kind in (("-wal", "wal"), ("-shm", "shm")):
                source = self.live_dir / f"app.db{suffix}"
                if not source.exists():
                    continue
                destination = quarantine_dir / f"live-app.db{suffix}.foreign-{foreign_tag}"
                os.rename(source, destination)
                actions.append(
                    {
                        "action": "quarantine_sidecar",
                        "kind": kind,
                        "source": str(source),
                        "destination": str(destination),
                        "belongs_to_gid": sidecar_gid,
                        "identity": file_identity(destination),
                    }
                )

            if main_gid is None:
                raise DrillFailure("cannot recover: canonical main matches no known generation manifest")
            correct_wal = self.generation_dir(main_gid) / "app.db-wal"
            if correct_wal.exists():
                shutil.copyfile(correct_wal, live_wal)
                actions.append(
                    {
                        "action": "install_correct_wal",
                        "gid": main_gid,
                        "source": str(correct_wal),
                        "destination": str(live_wal),
                        "sha256": sha256_file(live_wal),
                        "salt": read_wal_header(live_wal).get("salt") if read_wal_header(live_wal) else None,
                    }
                )
            stale_shm = live_shm
            if stale_shm.exists():
                stale_shm.unlink()
                actions.append({"action": "remove_stale_shm", "path": str(stale_shm)})

        # --- Open the repaired canonical database and verify logically.
        recovered = apsw.Connection(str(live_main))
        recovered.execute("pragma busy_timeout=10000")
        digest, row_count = logical_digest(recovered)
        tag = meta_value(recovered, "gen_tag")
        expected_digest = manifests[main_gid].digest if main_gid and main_gid in manifests else None
        digest_matches = expected_digest is not None and digest == expected_digest
        elapsed = time.monotonic() - started

        integrity = recovered.execute("pragma integrity_check").fetchone()[0]
        self.recovered = recovered

        report = RecoveryReport(
            root=str(self.root),
            run_id=run_id,
            elapsed_seconds=elapsed,
            canonical_main=canonical_main_header,
            canonical_wal=canonical_wal_header,
            canonical_main_identity=canonical_main_identity,
            main_gid=main_gid,
            main_identification=main_identification,
            sidecar_gid=sidecar_gid,
            sidecar_identification=sidecar_identification,
            page_size_match=page_size_match,
            pairing_consistent=pairing_consistent,
            actions=actions,
            recovered_digest=digest,
            recovered_row_count=row_count,
            recovered_tag=tag,
            expected_digest=expected_digest,
            digest_matches=digest_matches,
            integrity_check=integrity,
            quarantine_dir=str(quarantine_dir),
            handoff_ledger=handoff_ledger,
        )
        return report

    # --------------------------------------------------------------- lifecycle

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for connection in self._version_connections:
            try:
                connection.close()
            except Exception:
                pass
        self._version_connections.clear()
        if self.recovered is not None:
            try:
                self.recovered.close()
            except Exception:
                pass
            self.recovered = None
        for connection in self._holders.values():
            try:
                connection.close()
            except Exception:
                pass
        self._holders.clear()
        try:
            self.vfs.unregister()
        except Exception:
            pass


def hashlib_sha256_pattern(gid: str, seed: int, payload_size: int) -> bytes:
    """Build a fast deterministic per-generation payload pattern."""
    import hashlib

    block = hashlib.sha256(f"{gid}:{seed}".encode("utf-8")).digest()
    repeats = payload_size // len(block) + 2
    return (block * repeats)[:payload_size]
