# pack_audit.py -- Offline, multi-algorithm integrity audit of Git packs
# Copyright (C) 2026 The Dulwich contributors
#
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
# Dulwich is dual-licensed under the Apache License, Version 2.0 and the GNU
# General Public License as published by the Free Software Foundation; version 2.0
# or (at your option) any later version. You can redistribute it and/or
# modify it under the terms of either of these two licenses.
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# You should have received a copy of the licenses; if not, see
# <http://www.gnu.org/licenses/> for a copy of the GNU General Public License
# and <http://www.apache.org/licenses/LICENSE-2.0> for a copy of the Apache
# License, Version 2.0.
#

"""Offline integrity auditing of Git pack files.

A backup directory can hold packs written under more than one object
format: classic SHA-1 packs alongside SHA-256 packs. This module audits
each pack independently, without assuming a single repository-wide
algorithm. Every proof is made *within the algorithm that owns the data*:

* the index trailer is recomputed with the index's own hash function and
  compared to the checksum stored in the index;
* the pack checksum stored in the index is compared to the checksum stored
  in the pack trailer, both of which use the object format's hash;
* the pack trailer is recomputed over the pack contents;
* every object key recorded in the index is recomputed from the stored
  object contents using that same hash function, so an object name whose
  digest no longer matches its contents is attributed to the object rather
  than being confused with a transport-level checksum failure.

The two failure families the scenario calls out are kept distinct:

* :class:`PackAlgorithmError` -- the object format the index claims does
  not match the data it points at (a SHA-1/SHA-256 mix-up);
* :class:`PackIndexError` -- the index itself is malformed or truncated,
  including a checksum that fails because part of the index was dropped.

A damaged pack never prevents the others from being read: auditing a
directory collects the findings per pack and healthy packs are still
opened through :func:`open_healthy_pack`.

The audit streams objects one at a time and works against memory-mapped
pack/index files, so its extra resident memory is bounded by the longest
delta chain rather than by the size of the archive.
"""

from __future__ import annotations

import os
import struct
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field

from .object_format import (
    OBJECT_FORMAT_TYPE_NUMS,
    SHA1,
    SHA256,
    ObjectFormat,
)
from .pack import (
    OFS_DELTA,
    REF_DELTA,
    Pack,
    PackData,
    PackIndex,
    ResolveExtRefFn,
    UnresolvedDeltas,
    load_pack_index,
    obj_sha,
)

__all__ = [
    "PackAlgorithmError",
    "PackAuditError",
    "PackAuditReport",
    "PackIndexError",
    "PackObjectError",
    "audit_directory",
    "audit_pack",
    "detect_index_object_format",
    "iter_healthy_packs",
    "open_healthy_pack",
    "verify_pack",
]

#: Magic number shared by version 2 and version 3 pack index files.
_INDEX_MAGIC = b"\377tOc"

#: Header layout constants for version 2/3 indexes. A v2 index opens with a
#: 4-byte magic and 4-byte version followed by the 256-entry fan-out table; a
#: v3 index inserts two more 4-byte words before that fan-out table.
_V2_HEADER_SIZE = 8 + 0x100 * 4
_V3_HEADER_SIZE = 16 + 0x100 * 4
#: Offset of the fan-out table's final entry, which holds the object count.
_FANOUT_COUNT_OFFSET = 8 + 0x100 * 4 - 4


class PackAuditError(Exception):
    """Base class for every failure raised while auditing a pack.

    The concrete subclasses let callers tell the failure families apart
    without parsing error strings.
    """

    def __init__(self, path: str | os.PathLike[str], message: str) -> None:
        """Initialize a pack audit error.

        Args:
            path: Pack base path (without the ``.pack``/``.idx`` suffix) or
                the specific file that failed.
            message: Human readable description of the failure.
        """
        self.path = os.fspath(path)
        super().__init__(f"{self.path}: {message}")


class PackIndexError(PackAuditError):
    """The pack index is malformed, truncated or fails its own checksum.

    This covers an index that cannot be parsed in full and an index whose
    stored checksum no longer matches its contents, which is the signature
    of a partially dropped write.
    """


class PackAlgorithmError(PackAuditError):
    """The hash algorithm claimed by the index does not match the data.

    Raised when the object format embedded in the index disagrees with the
    one supplied by the caller, or when the pack/index checksums use a
    digest length that is inconsistent with that algorithm.
    """


class PackObjectError(PackAuditError):
    """An object key recorded in the index does not match its contents.

    The object's name, recomputed from its stored contents under the
    pack's own hash function, differs from the name held in the index.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        expected: bytes,
        got: bytes,
        offset: int | None = None,
    ) -> None:
        """Initialize a pack object error.

        Args:
            path: Pack base path that contains the object.
            expected: Object name stored in the index (binary digest).
            got: Object name recomputed from the contents (binary digest).
            offset: Offset of the object in the pack, if known.
        """
        self.expected = bytes(expected)
        self.got = bytes(got)
        self.offset = offset
        super().__init__(
            path,
            f"object name mismatch at offset {offset}: "
            f"index holds {self.expected.hex()}, contents hash to "
            f"{self.got.hex()}",
        )


@dataclass
class PackAuditReport:
    """Outcome of auditing a single pack base path.

    Attributes:
        path: Pack base path (without the ``.pack``/``.idx`` suffix).
        healthy: True when no error was found.
        object_format: Object format the index declares, or None when it
            could not even be read.
        num_objects: Number of objects the index records, or None when the
            index could not be parsed.
        errors: Every error found for this pack, in detection order. An
            empty list means the pack is healthy.
    """

    path: str
    healthy: bool = True
    object_format: ObjectFormat | None = None
    num_objects: int | None = None
    errors: list[PackAuditError] = field(default_factory=list)

    def __bool__(self) -> bool:
        """Return True when the audited pack is healthy."""
        return self.healthy


def _expected_v2_size(num_objects: int, object_format: ObjectFormat) -> int:
    """Return the on-disk size a v2 index must have for a hash width.

    Args:
        num_objects: Number of objects recorded by the fan-out table.
        object_format: Object format whose digest width to use.

    Returns:
        Expected index file size in bytes.
    """
    hash_size = object_format.oid_length
    return (
        _V2_HEADER_SIZE
        + hash_size * num_objects  # object names
        + 4 * num_objects  # CRC32 table
        + 4 * num_objects  # 4-byte offset table
        + 2 * hash_size  # pack + index trailer digests
    )


def _expected_v3_size(num_objects: int, object_format: ObjectFormat) -> int:
    """Return the on-disk size a v3 index must have for a hash width.

    A v3 index prepends two extra 4-byte words (hash format and shortened
    object-name length) to the v2 layout.

    Args:
        num_objects: Number of objects recorded by the fan-out table.
        object_format: Object format whose digest width to use.

    Returns:
        Expected index file size in bytes.
    """
    return _expected_v2_size(num_objects, object_format) + (
        _V3_HEADER_SIZE - _V2_HEADER_SIZE
    )


def _infer_v2_object_format(
    idx_path: str, contents: bytes, num_objects: int
) -> ObjectFormat:
    """Infer the hash algorithm of a version 2 index from its geometry.

    A version 2 index carries no explicit algorithm identifier, but its hash
    width appears in two places: every object name and both trailer digests.
    For each candidate width the on-disk size is fully determined, so the
    width whose expected size equals the real file size is the algorithm.

    Args:
        idx_path: Path to the ``.idx`` file (for error reporting).
        contents: Raw index bytes.
        num_objects: Object count read from the fan-out table.

    Returns:
        The matching :class:`ObjectFormat`.

    Raises:
        PackIndexError: If the file is truncated or no hash width fits.
        PackAlgorithmError: If more than one hash width fits (ambiguous).
    """
    file_size = len(contents)
    matches = [
        candidate
        for candidate in (SHA1, SHA256)
        if file_size == _expected_v2_size(num_objects, candidate)
    ]

    if not matches:
        raise PackIndexError(
            idx_path,
            "index size does not match either SHA-1 or SHA-256 geometry for "
            f"{num_objects} objects (file is {file_size} bytes)",
        )
    if len(matches) > 1:
        raise PackAlgorithmError(
            idx_path,
            "index geometry is consistent with more than one hash algorithm",
        )
    return matches[0]


def detect_index_object_format(
    idx_path: str | os.PathLike[str],
) -> ObjectFormat:
    """Detect the object format a pack index was written under.

    The detection reads only the index header and geometry and never assumes
    the repository's configured algorithm:

    * a version 3 index carries an explicit hash format identifier
      (``1`` for SHA-1, ``2`` for SHA-256);
    * a version 2 index has no such tag, so the hash width is inferred from
      the file size (both Git and Dulwich write SHA-256 packs with v2
      indexes whose names and trailer digests are 32 bytes wide);
    * a legacy version 1 index is always SHA-1.

    Args:
        idx_path: Path to the ``.idx`` file.

    Returns:
        The :class:`~dulwich.object_format.ObjectFormat` of the index.

    Raises:
        PackIndexError: If the file is too short to hold a header, has an
            unknown magic/version, or is truncated.
        PackAlgorithmError: If a v3 index names an unsupported hash format.
    """
    try:
        with open(idx_path, "rb") as f:
            contents = f.read()
    except OSError as exc:
        raise PackIndexError(idx_path, f"cannot read index: {exc}") from exc

    if len(contents) < 4:
        raise PackIndexError(idx_path, "index is too short to contain a header")

    # Legacy version 1: no magic, the 256-entry fan-out table begins at once.
    if contents[:4] != _INDEX_MAGIC:
        if len(contents) < _V2_HEADER_SIZE:
            raise PackIndexError(
                idx_path, "v1 index is shorter than its fan-out table"
            )
        return SHA1

    if len(contents) < 8:
        raise PackIndexError(idx_path, "index header is truncated")
    (version,) = struct.unpack_from(">L", contents, 4)

    if version == 2:
        if len(contents) < _V2_HEADER_SIZE:
            raise PackIndexError(idx_path, "v2 index header is truncated")
        (num_objects,) = struct.unpack_from(
            ">L", contents, _FANOUT_COUNT_OFFSET
        )
        return _infer_v2_object_format(
            os.fspath(idx_path), contents, num_objects
        )

    if version == 3:
        if len(contents) < _V3_HEADER_SIZE:
            raise PackIndexError(idx_path, "v3 index header is truncated")
        (hash_format,) = struct.unpack_from(">L", contents, 8)
        (num_objects,) = struct.unpack_from(
            ">L", contents, _V3_HEADER_SIZE - 4
        )
        try:
            object_format = OBJECT_FORMAT_TYPE_NUMS[hash_format]
        except KeyError as exc:
            raise PackAlgorithmError(
                idx_path, f"unknown hash format identifier {hash_format}"
            ) from exc
        # A v3 trailer is equally geometry-determined, so cross-check it.
        if len(contents) != _expected_v3_size(num_objects, object_format):
            raise PackIndexError(
                idx_path,
                "v3 index size does not match its declared hash width",
            )
        return object_format

    raise PackIndexError(idx_path, f"unsupported pack index version {version}")


def _index_is_truncated(idx_path: str, object_format: ObjectFormat) -> bool:
    """Return whether the index file is missing part of its fixed layout.

    Version 2 and 3 indexes end with two digests (the pack checksum and the
    index checksum), each ``oid_length`` bytes, and every table before them is
    fixed-width given the object count in the fan-out table. A file shorter
    than that exact size has clearly lost a tail write, independent of
    whether the checksum itself still matches.

    Args:
        idx_path: Path to the ``.idx`` file.
        object_format: Object format declared by the index.

    Returns:
        True when the file is shorter than its layout requires.
    """
    try:
        with open(idx_path, "rb") as f:
            head = f.read(_V2_HEADER_SIZE)
        size = os.path.getsize(idx_path)
    except OSError:
        return True

    if len(head) < 4 or head[:4] != _INDEX_MAGIC:
        # A legacy v1 index still needs at least its two trailer digests.
        return size < 2 * object_format.oid_length

    if len(head) < _V2_HEADER_SIZE:
        return True
    (version,) = struct.unpack_from(">L", head, 4)
    (num_objects,) = struct.unpack_from(">L", head, _FANOUT_COUNT_OFFSET)
    if version == 3:
        expected_size = _expected_v3_size(num_objects, object_format)
    else:
        expected_size = _expected_v2_size(num_objects, object_format)
    return size < expected_size


def _check_index(
    idx_path: str,
    object_format: ObjectFormat,
) -> PackIndex:
    """Load and structurally check a pack index.

    Args:
        idx_path: Path to the ``.idx`` file.
        object_format: Object format the caller expects.

    Returns:
        The loaded, checksum-verified :class:`PackIndex`.

    Raises:
        PackIndexError: If the index is truncated or fails its checksum.
        PackAlgorithmError: If the expected and embedded formats disagree.
    """
    if _index_is_truncated(idx_path, object_format):
        raise PackIndexError(
            idx_path,
            "pack index is truncated: it cannot hold its pack and index "
            f"checksums ({object_format.name})",
        )
    try:
        index = load_pack_index(idx_path, object_format)
    except PackAuditError:
        raise
    except AssertionError as exc:
        message = str(exc)
        if "Object format mismatch" in message or "object format" in message:
            raise PackAlgorithmError(idx_path, message) from exc
        raise PackIndexError(idx_path, message) from exc
    except (struct.error, ValueError, IndexError, MemoryError) as exc:
        raise PackIndexError(idx_path, f"malformed pack index: {exc}") from exc

    try:
        index.check()
    except AssertionError as exc:
        raise PackIndexError(idx_path, str(exc)) from exc
    except Exception as exc:
        # ChecksumMismatch and friends all indicate a dropped/corrupt index.
        raise PackIndexError(idx_path, f"index checksum failed: {exc}") from exc
    return index


def _check_pack_data(
    pack_path: str,
    object_format: ObjectFormat,
    expected_checksum: bytes,
) -> PackData:
    """Load a pack and prove its trailer against the index reference.

    Args:
        pack_path: Path to the ``.pack`` file.
        object_format: Object format the pack was written under.
        expected_checksum: Pack checksum recorded in the index.

    Returns:
        The loaded, checksum-verified :class:`PackData`.

    Raises:
        PackAlgorithmError: If a digest length is inconsistent with the
            object format.
        PackIndexError: If the stored and recomputed pack checksums differ
            or the pack cannot be parsed.
    """
    if len(expected_checksum) != object_format.oid_length:
        raise PackAlgorithmError(
            pack_path,
            f"index pack checksum is {len(expected_checksum)} bytes but "
            f"{object_format.name} expects {object_format.oid_length}",
        )
    try:
        data = PackData(pack_path, object_format=object_format)
    except PackAuditError:
        raise
    except AssertionError as exc:
        raise PackIndexError(pack_path, str(exc)) from exc
    except (struct.error, ValueError, IndexError, OSError, MemoryError) as exc:
        raise PackIndexError(pack_path, f"malformed pack: {exc}") from exc

    stored = data.get_stored_checksum()
    if len(stored) != object_format.oid_length:
        data.close()
        raise PackAlgorithmError(
            pack_path,
            f"pack trailer is {len(stored)} bytes but {object_format.name} "
            f"expects {object_format.oid_length}",
        )
    if stored != expected_checksum:
        data.close()
        raise PackIndexError(
            pack_path,
            "pack checksum does not match the checksum stored in the index "
            f"(index references {expected_checksum.hex()}, pack trailer is "
            f"{stored.hex()})",
        )
    try:
        data.check()
    except Exception as exc:
        data.close()
        raise PackIndexError(
            pack_path, f"pack content checksum failed: {exc}"
        ) from exc
    return data


def _attest_objects(base_path: str, pack: Pack) -> Iterator[PackObjectError]:
    """Recompute every object key from its contents under the pack's hash.

    Non-delta objects are streamed straight from the memory-mapped pack:
    each one is inflated, hashed and released before the next is read. Delta
    objects are resolved through the pack, whose bounded LRU base cache keeps
    resident memory proportional to the longest delta chain rather than the
    total archive size. Every recomputed digest is compared to the name the
    index records for that offset. Thin-pack external bases are served via
    the pack's configured ``resolve_ext_ref``.

    Args:
        base_path: Pack base path, used to build error paths.
        pack: Pack whose data and index have already passed their checksums.

    Yields:
        One :class:`PackObjectError` per object whose key does not match.
    """
    data = pack.data
    index = pack.index
    recorded_names: dict[int, bytes] = {}
    for name, offset, _crc32 in index.iterentries():
        recorded_names[offset] = bytes(name)

    hash_func = data.object_format.hash_func
    ext_refs: list[bytes] = []

    for unpacked in data.iter_unpacked():
        assert unpacked.offset is not None
        offset = unpacked.offset

        if unpacked.pack_type_num in (OFS_DELTA, REF_DELTA):
            try:
                type_num, obj = pack.resolve_object(
                    offset,
                    unpacked.pack_type_num,
                    unpacked._obj(),
                )
            except UnresolvedDeltas as exc:
                # A thin pack whose external base the caller cannot supply.
                ext_refs.extend(exc.shas)
                continue
            if isinstance(obj, bytes):
                chunks = [obj]
            else:
                assert isinstance(obj, list), obj
                chunks = obj
        else:
            type_num = unpacked.pack_type_num
            chunks = list(unpacked.decomp_chunks)

        computed = obj_sha(type_num, chunks, hash_func)
        recorded = recorded_names.pop(offset, None)
        if recorded is None:
            yield PackObjectError(base_path, b"", computed, offset)
        elif computed != recorded:
            yield PackObjectError(base_path, recorded, computed, offset)

    if ext_refs:
        raise UnresolvedDeltas(list(dict.fromkeys(ext_refs)))

    # Index entries never produced by the pack are missing objects.
    for offset, recorded in sorted(recorded_names.items()):
        yield PackObjectError(base_path, recorded, b"", offset)


def audit_pack(
    base_path: str | os.PathLike[str],
    *,
    object_format: ObjectFormat | str | None = None,
    resolve_ext_ref: ResolveExtRefFn | None = None,
) -> PackAuditReport:
    """Audit one ``.pack``/``.idx`` pair without raising.

    The object format is normally auto-detected from the index header, so a
    directory mixing SHA-1 and SHA-256 packs can be audited uniformly. An
    explicit ``object_format`` forces an algorithm and turns a disagreement
    into a :class:`PackAlgorithmError`.

    Args:
        base_path: Pack path without the ``.pack``/``.idx`` extension.
        object_format: Optional explicit format or format name
            (``"sha1"``/``"sha256"``). When omitted it is detected.
        resolve_ext_ref: Optional resolver for thin-pack external bases.

    Returns:
        A :class:`PackAuditReport` describing every finding. The report is
        truthy when the pack is healthy.
    """
    base = os.fspath(base_path)
    idx_path = base + ".idx"
    pack_path = base + ".pack"
    report = PackAuditReport(path=base)

    if isinstance(object_format, str):
        from .object_format import get_object_format

        object_format = get_object_format(object_format)

    try:
        detected = detect_index_object_format(idx_path)
    except PackAuditError as exc:
        report.healthy = False
        report.errors.append(exc)
        return report

    report.object_format = detected
    if object_format is not None and object_format != detected:
        report.healthy = False
        report.errors.append(
            PackAlgorithmError(
                idx_path,
                f"caller expected {object_format.name} but index declares "
                f"{detected.name}",
            )
        )
        return report

    try:
        index = _check_index(idx_path, detected)
    except PackAuditError as exc:
        report.healthy = False
        report.errors.append(exc)
        return report

    report.num_objects = len(index)

    pack_checksum = index.get_pack_checksum()
    if pack_checksum is None:
        index.close()
        report.healthy = False
        report.errors.append(
            PackIndexError(
                idx_path, "index does not record a pack checksum"
            )
        )
        return report

    try:
        data = _check_pack_data(pack_path, detected, pack_checksum)
    except PackAuditError as exc:
        index.close()
        report.healthy = False
        report.errors.append(exc)
        return report

    if len(index) != len(data):
        report.healthy = False
        report.errors.append(
            PackIndexError(
                base,
                f"object count mismatch: index has {len(index)} entries but "
                f"pack contains {len(data)} objects",
            )
        )

    # Reuse the already checksum-verified data and index instead of reopening
    # them. The pack owns neither object's lifecycle here, so it is closed for
    # cache cleanup while data/index are closed explicitly in ``finally``.
    pack = Pack.from_objects(data, index)
    pack.resolve_ext_ref = resolve_ext_ref
    try:
        for err in _attest_objects(base, pack):
            report.healthy = False
            report.errors.append(err)
    except UnresolvedDeltas as exc:
        report.healthy = False
        report.errors.append(
            PackIndexError(
                base, f"unresolvable delta bases: {list(exc.shas)!r}"
            )
        )
    except (
        AssertionError,
        ValueError,
        struct.error,
        zlib.error,
        IndexError,
    ) as exc:
        report.healthy = False
        report.errors.append(
            PackIndexError(base, f"could not unpack pack objects: {exc}")
        )
    finally:
        pack._data = None
        pack._idx = None
        data.close()
        index.close()

    return report


def verify_pack(
    base_path: str | os.PathLike[str],
    *,
    object_format: ObjectFormat | str | None = None,
    resolve_ext_ref: ResolveExtRefFn | None = None,
) -> PackAuditReport:
    """Audit a pack and raise the first error if it is not healthy.

    This is the strict counterpart of :func:`audit_pack` for callers that
    prefer exception-based handling.

    Args:
        base_path: Pack path without the ``.pack``/``.idx`` extension.
        object_format: Optional explicit format or format name.
        resolve_ext_ref: Optional resolver for thin-pack external bases.

    Returns:
        The healthy :class:`PackAuditReport`.

    Raises:
        PackAuditError: The first finding, whose concrete type identifies
            the failure family.
    """
    report = audit_pack(
        base_path,
        object_format=object_format,
        resolve_ext_ref=resolve_ext_ref,
    )
    if not report.healthy:
        raise report.errors[0]
    return report


def audit_directory(
    pack_dir: str | os.PathLike[str],
    *,
    object_format: ObjectFormat | str | None = None,
    resolve_ext_ref: ResolveExtRefFn | None = None,
) -> list[PackAuditReport]:
    """Audit every complete ``.pack``/``.idx`` pair in a directory.

    Each pair is audited independently: an error in one pack is recorded and
    auditing continues with the rest, so a single corrupt backup cannot hide
    the healthy packs beside it.

    Args:
        pack_dir: Directory containing pack files.
        object_format: Optional explicit format applied to every pack. When
            omitted (the default) each index declares its own algorithm.
        resolve_ext_ref: Optional resolver for thin-pack external bases.

    Returns:
        One :class:`PackAuditReport` per pack base path, sorted by path.
    """
    directory = os.fspath(pack_dir)
    try:
        names = os.listdir(directory)
    except OSError as exc:
        raise PackIndexError(directory, f"cannot read pack directory: {exc}") from exc

    bases = sorted(
        os.path.join(directory, name[: -len(".pack")])
        for name in names
        if name.endswith(".pack") and name[: -len(".pack")] + ".idx" in names
    )
    return [
        audit_pack(
            base,
            object_format=object_format,
            resolve_ext_ref=resolve_ext_ref,
        )
        for base in bases
    ]


def open_healthy_pack(
    base_path: str | os.PathLike[str],
    *,
    object_format: ObjectFormat | str | None = None,
    resolve_ext_ref: ResolveExtRefFn | None = None,
) -> Pack:
    """Open a pack only after it passes a full audit.

    Args:
        base_path: Pack path without the ``.pack``/``.idx`` extension.
        object_format: Optional explicit format or format name.
        resolve_ext_ref: Optional resolver for thin-pack external bases.

    Returns:
        An open, verified :class:`~dulwich.pack.Pack`. The caller owns it and
        must call ``close()`` (or use it as a context manager).

    Raises:
        PackAuditError: If the pack is not fully healthy.
    """
    report = verify_pack(
        base_path,
        object_format=object_format,
        resolve_ext_ref=resolve_ext_ref,
    )
    assert report.object_format is not None
    return Pack(
        os.fspath(base_path),
        object_format=report.object_format,
        resolve_ext_ref=resolve_ext_ref,
    )


def iter_healthy_packs(
    pack_dir: str | os.PathLike[str],
    *,
    object_format: ObjectFormat | str | None = None,
    resolve_ext_ref: ResolveExtRefFn | None = None,
) -> Iterator[tuple[PackAuditReport, Pack]]:
    """Yield ``(report, pack)`` for every healthy pack in a directory.

    Corrupt packs are skipped rather than raised, mirroring
    :func:`audit_directory`. Packs yielded here are opened lazily and owned
    by the caller, which is responsible for closing them.

    Args:
        pack_dir: Directory containing pack files.
        object_format: Optional explicit format applied to every pack.
        resolve_ext_ref: Optional resolver for thin-pack external bases.

    Yields:
        Tuples of the healthy :class:`PackAuditReport` and an open
        :class:`~dulwich.pack.Pack`.
    """
    for report in audit_directory(
        pack_dir,
        object_format=object_format,
        resolve_ext_ref=resolve_ext_ref,
    ):
        if not report.healthy:
            continue
        yield report, Pack(
            report.path,
            object_format=report.object_format,  # type: ignore[arg-type]
            resolve_ext_ref=resolve_ext_ref,
        )
