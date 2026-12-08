"""Generation-pinned APSW VFS.

The routing VFS gives every service connection an explicit generation pin.
A connection is opened with the synthetic logical name::

    <root>/.routed/<gid>/app.db

SQLite then derives the sidecar names by suffix (``app.db-wal``,
``app.db-shm``, ``app.db-journal``).  :meth:`GenerationRouter.resolve` maps
each of those names to the *same generation directory*
(``<root>/generations/<gid>/app.db[<suffix>]``) before the base Unix VFS opens
anything.  Consequently two connections that use the same logical path shape
but different ``gid`` can never share a WAL or SHM, even though the on-disk
file names are identical.

Every open is recorded together with the real ``fstat`` identity of the
resolved file and a strong reference to the APSW ``VFSFile`` object, giving
the drill the "real handle" evidence the task requires.
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import apsw

from .identity import file_identity


def name_to_string(name: Any) -> str:
    """Normalize the ``name`` argument of ``VFS.xOpen`` to a path string."""
    if name is None:
        return ""
    if isinstance(name, str):
        return name
    # APSW URIFilename exposes filename()/parameters(); str() is the URI.
    filename_method = getattr(name, "filename", None)
    if callable(filename_method):
        try:
            value = filename_method()
            if value:
                return str(value)
        except Exception:
            pass
    return str(name)


def kind_of_filename(path: str) -> str:
    """Classify a SQLite file name as main/wal/shm/journal."""
    if path.endswith("-wal"):
        return "wal"
    if path.endswith("-shm"):
        return "shm"
    if path.endswith("-journal"):
        return "journal"
    return "main"


@dataclass
class OpenRecord:
    """One ``xOpen`` call observed through the routing VFS."""

    sequence: int
    requested_name: str
    resolved_path: str
    kind: str
    gid: str | None
    input_flags: int
    output_flags: int | None
    identity: dict[str, Any] | None
    file_object: Any = field(repr=False, default=None)


class VFSHandleRegistry:
    """Collects :class:`OpenRecord` objects for a VFS instance."""

    def __init__(self) -> None:
        self._records: list[OpenRecord] = []
        self._lock = threading.Lock()
        self._sequence = 0

    def add(
        self,
        *,
        requested_name: str,
        resolved_path: str,
        kind: str,
        gid: str | None,
        flags: list[int] | tuple[int, ...],
        output_flags: int | None,
        file_object: Any,
    ) -> OpenRecord:
        with self._lock:
            self._sequence += 1
            sequence = self._sequence
        try:
            identity = file_identity(resolved_path)
        except OSError:
            identity = None
        record = OpenRecord(
            sequence=sequence,
            requested_name=requested_name,
            resolved_path=resolved_path,
            kind=kind,
            gid=gid,
            input_flags=int(flags[0]) if flags else 0,
            output_flags=output_flags,
            identity=identity,
            file_object=file_object,
        )
        with self._lock:
            self._records.append(record)
        return record

    @property
    def records(self) -> list[OpenRecord]:
        with self._lock:
            return list(self._records)

    def for_generation(self, gid: str) -> list[OpenRecord]:
        return [record for record in self.records if record.gid == gid]

    def identities(self, gid: str | None = None, kind: str | None = None) -> list[dict[str, Any]]:
        result = []
        for record in self.records:
            if gid is not None and record.gid != gid:
                continue
            if kind is not None and record.kind != kind:
                continue
            if record.identity is not None:
                result.append(
                    {
                        "gid": record.gid,
                        "kind": record.kind,
                        "resolved_path": record.resolved_path,
                        "dev": record.identity["dev"],
                        "ino": record.identity["ino"],
                        "size": record.identity["size"],
                    }
                )
        return result


class GenerationRouter:
    """Maps synthetic generation logical names to concrete generation dirs."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root).resolve()
        self.routed_namespace = self.root / ".routed"
        self._generation_dirs: dict[str, Path] = {}
        self._lock = threading.Lock()

    def register_generation(self, gid: str, generation_dir: str | os.PathLike[str]) -> Path:
        directory = Path(generation_dir).resolve()
        with self._lock:
            self._generation_dirs[gid] = directory
        return directory

    def logical_main_name(self, gid: str) -> str:
        """The synthetic name passed to ``apsw.Connection(..., vfs=...)``."""
        return str(self.routed_namespace / gid / "app.db")

    def generation_dir(self, gid: str) -> Path:
        with self._lock:
            directory = self._generation_dirs.get(gid)
        if directory is None:
            directory = self.root / "generations" / gid
            self.register_generation(gid, directory)
        return directory

    def resolve(self, name: str) -> tuple[Path, str, str | None]:
        """Resolve any VFS file name to ``(real_path, kind, gid)``.

        Names inside the routed namespace are pinned to their generation
        directory.  Any other name is passed through unchanged (the VFS is
        only used for generation-pinned connections, but keeping the fallback
        makes the VFS safe for auxiliary files).
        """
        text = name_to_string(name)
        kind = kind_of_filename(text)
        namespace_prefix = str(self.routed_namespace) + os.sep
        if text.startswith(namespace_prefix):
            remainder = text[len(namespace_prefix) :]
            parts = [part for part in remainder.split(os.sep) if part]
            if parts:
                gid = parts[0]
                file_name = parts[-1]
                return self.generation_dir(gid) / file_name, kind, gid
        return Path(text), kind, None

    def resolve_path(self, name: str) -> Path:
        return self.resolve(name)[0]


class RoutedVFSFile(apsw.VFSFile):
    """A ``VFSFile`` that delegates all I/O to the inherited default VFS.

    The base file is opened on the *resolved* generation path (we pass ``""``
    as the VFS to inherit, i.e. the default Unix VFS, which also supplies the
    xShm/WAL implementation).  No I/O method is overridden, so WAL behaviour
    is exactly the native one; we only attach identity bookkeeping.
    """

    def __init__(
        self,
        *,
        requested_name: str,
        resolved_path: Path,
        flags: list[int],
        registry: VFSHandleRegistry,
        kind: str,
        gid: str | None,
    ) -> None:
        self._registry = registry
        self._requested_name = requested_name
        self._resolved_path = resolved_path
        # Open through the default VFS ("") at the redirected real path.
        super().__init__("", str(resolved_path), flags)
        output_flags = flags[1] if isinstance(flags, (list, tuple)) and len(flags) > 1 else None
        registry.add(
            requested_name=requested_name,
            resolved_path=str(resolved_path),
            kind=kind,
            gid=gid,
            flags=flags,
            output_flags=output_flags,
            file_object=self,
        )

    def __repr__(self) -> str:  # pragma: no cover - diagnostic only
        return f"<RoutedVFSFile gid={self._gid if hasattr(self, '_gid') else '?'} {self._resolved_path!r}>"


class GenerationRoutingVFS(apsw.VFS):
    """APSW VFS that enforces generation/sidecar co-location."""

    def __init__(self, router: GenerationRouter, name: str) -> None:
        self.router = router
        self.vfs_name = name
        self.registry = VFSHandleRegistry()
        # Inherit every OS method (including WAL xShm) from the default VFS.
        super().__init__(name, base="")

    def xOpen(self, name: Any, flags: list[int]) -> RoutedVFSFile:
        requested = name_to_string(name)
        resolved, kind, gid = self.router.resolve(requested)
        # A routing VFS owns the generation directory namespace; make sure the
        # target directory exists for create-style opens (the service normally
        # creates generation dirs at build time).
        input_flags = int(flags[0]) if flags else 0
        if input_flags & apsw.SQLITE_OPEN_CREATE:
            resolved.parent.mkdir(parents=True, exist_ok=True)
        return RoutedVFSFile(
            requested_name=requested,
            resolved_path=resolved,
            flags=flags,
            registry=self.registry,
            kind=kind,
            gid=gid,
        )

    def xAccess(self, pathname: str, flags: int) -> bool:
        real_path = self.router.resolve_path(name_to_string(pathname))
        try:
            if flags == 0:  # SQLITE_ACCESS_EXISTS
                return real_path.exists()
            if flags == 2:  # SQLITE_ACCESS_READ
                return os.access(real_path, os.R_OK)
            return os.access(real_path, os.R_OK | os.W_OK)  # SQLITE_ACCESS_READWRITE
        except OSError:
            return False

    def xDelete(self, filename: str, syncdir: bool) -> None:
        real_path = self.router.resolve_path(name_to_string(filename))
        try:
            os.remove(real_path)
        except FileNotFoundError:
            # SQLite treats a missing file during delete as IOERR_DELETE_NOENT;
            # our routed workload never deletes generation files.
            raise

    def xFullPathname(self, name: str) -> str:
        text = name_to_string(name)
        if not text:
            return text
        return os.path.abspath(text)

    def open_connection(self, gid: str, *, read_only: bool = False, cache_size: int = 100):
        """Open an APSW connection pinned to ``gid`` through this VFS."""
        logical_name = self.router.logical_main_name(gid)
        if read_only:
            flags = apsw.SQLITE_OPEN_READONLY
            return apsw.Connection(logical_name, flags=flags, vfs=self.vfs_name, statementcachesize=cache_size)
        return apsw.Connection(
            logical_name,
            flags=apsw.SQLITE_OPEN_READWRITE | apsw.SQLITE_OPEN_CREATE,
            vfs=self.vfs_name,
            statementcachesize=cache_size,
        )
