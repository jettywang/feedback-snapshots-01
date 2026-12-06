"""Version-checked, atomic output for rendered README previews.

The CLI writes previews to a file that an index may read at any time.  A
preview must therefore never be observable half-written, and an older
candidate must not overwrite a newer preview that was published while the
older candidate was still being prepared.

The writer separates four phases:

1. capture the version of the output the candidate was prepared against,
2. render and clean the candidate (handled by the caller),
3. write the complete result to a temporary file in the target directory and
   flush it to disk,
4. compare the target's current version with the captured version and only
   then atomically replace it.

A version is the SHA-256 digest of the output file's bytes.  ``None`` means the
file did not exist (a new artifact).  A conflict means another process changed
the target after this candidate was prepared, so the candidate needs a new
review before it may replace the published version.
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import IO

try:  # pragma: no cover - platform specific
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:  # pragma: no cover - platform specific
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]


_CHUNK_SIZE = 1024 * 1024
_DIGEST_PREFIX = "sha256:"


class OutputError(Exception):
    """Base class for file-output failures."""


class OutputConflictError(OutputError):
    """The candidate was prepared against a version that is no longer present."""

    def __init__(
        self,
        path: pathlib.Path,
        expected: str | None,
        actual: str | None,
    ) -> None:
        self.path = path
        self.expected = expected
        self.actual = actual
        super().__init__(
            f"{path} changed since this candidate was prepared: "
            f"expected {_describe(expected)}, found {_describe(actual)}"
        )


class OutputWriteError(OutputError):
    """The complete candidate could not be written or published."""


@dataclass(frozen=True)
class PreparedOutput:
    """An output path and the version a candidate is allowed to replace."""

    path: pathlib.Path
    version: str | None


def _describe(version: str | None) -> str:
    return "an absent file" if version is None else version


def output_version(path: pathlib.Path) -> str | None:
    """Return the version token for *path*, or ``None`` if it is absent."""

    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fp:
            while chunk := fp.read(_CHUNK_SIZE):
                digest.update(chunk)
    except FileNotFoundError:
        return None
    return _DIGEST_PREFIX + digest.hexdigest()


def normalize_version(value: str) -> str | None:
    """Normalize a user-supplied version token.

    ``absent`` (and a few obvious spellings of it) means a new artifact;
    otherwise a bare SHA-256 hex digest or a ``sha256:`` token is accepted.
    """

    value = value.strip()
    if value.lower() in {"", "absent", "none", "-"}:
        return None
    if value.startswith(_DIGEST_PREFIX):
        value = value[len(_DIGEST_PREFIX):]
    if len(value) != 64 or any(char not in "0123456789abcdefABCDEF" for char in value):
        raise ValueError(
            "expected a sha256 hex digest, 'sha256:<digest>', or 'absent'; "
            f"got {value!r}"
        )
    return _DIGEST_PREFIX + value.lower()


def snapshot_output(path: pathlib.Path) -> PreparedOutput:
    """Capture the version of *path* before a candidate is prepared."""

    try:
        version = output_version(path)
    except OSError as exc:
        raise OutputWriteError(
            f"cannot read the current version of {path}: {exc}"
        ) from exc
    return PreparedOutput(path, version)


def commit_output(prepared: PreparedOutput, rendered: str) -> str:
    """Publish *rendered* only if the target still has *prepared.version*.

    The complete payload is written and synced to a temporary file first.  The
    existing artifact remains untouched if writing fails or if the target
    changed in the meantime.  Returns the version token of the published
    artifact so a later candidate can name the version it replaces.
    """

    path = prepared.path
    data = (rendered + "\n").encode("utf-8")
    version = _DIGEST_PREFIX + hashlib.sha256(data).hexdigest()
    tmp = _write_temporary(path, data)
    published = False
    try:
        _preserve_mode(tmp, path)
        try:
            with _directory_lock(path.parent):
                actual = output_version(path)
                if actual != prepared.version:
                    raise OutputConflictError(path, prepared.version, actual)
                os.replace(tmp, path)
                published = True
        except OutputConflictError:
            raise
        except OSError as exc:
            raise OutputWriteError(
                f"cannot publish the prepared preview to {path}: {exc}"
            ) from exc
        _sync_directory(path.parent)
    finally:
        if not published:
            tmp.unlink(missing_ok=True)
    return version


def _write_temporary(path: pathlib.Path, data: bytes) -> pathlib.Path:
    """Write *data* to a synced temporary file in *path*'s directory."""

    try:
        fd, name = tempfile.mkstemp(
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=path.parent,
        )
    except OSError as exc:
        raise OutputWriteError(
            f"cannot create a temporary file next to {path}: {exc}"
        ) from exc

    tmp = pathlib.Path(name)
    try:
        with os.fdopen(fd, "wb") as fp:
            _write_bytes(fp, data)
            fp.flush()
            os.fsync(fp.fileno())
    except OutputError:
        tmp.unlink(missing_ok=True)
        raise
    except OSError as exc:
        tmp.unlink(missing_ok=True)
        raise OutputWriteError(
            f"cannot write a complete preview next to {path}: {exc}"
        ) from exc
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return tmp


def _write_bytes(fp: IO[bytes], data: bytes) -> None:
    fp.write(data)


def _preserve_mode(tmp: pathlib.Path, target: pathlib.Path) -> None:
    try:
        mode = stat.S_IMODE(target.stat().st_mode)
    except FileNotFoundError:
        mode = 0o644
    except OSError:
        return
    with suppress(OSError):
        os.chmod(tmp, mode)


@contextmanager
def _directory_lock(directory: pathlib.Path) -> Iterator[None]:
    """Serialize the version check and replacement within *directory*."""

    if fcntl is not None:  # pragma: no cover - exercised on POSIX
        fd = os.open(directory, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
    elif msvcrt is not None:  # pragma: no cover - Windows
        lock_path = directory / ".readme_renderer-output.lock"
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            yield
        finally:
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            os.close(fd)
    else:  # pragma: no cover - exotic platforms
        yield


def _sync_directory(directory: pathlib.Path) -> None:
    """Best effort: make the completed rename durable where supported."""

    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
