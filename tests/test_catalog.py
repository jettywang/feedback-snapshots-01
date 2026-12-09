"""Metadata-only catalog inspection tests.

These cover the contract of :func:`py7zr.read_catalog`: it reads directory
metadata without expanding a single payload member and reports an explicit
trust status instead of treating every listable header as fully valid.

The three statuses are exercised directly:

* a plain header and an encoded header carrying an inner CRC are TRUSTED;
* an encoded header without an inner digest, and a header that omits optional
  per-file metadata, are listable but only PARTIAL;
* a structurally damaged header never yields a success catalog.
"""

import io
import os
import struct

import pytest

from py7zr import Bad7zFile, CatalogStatus, SevenZipFile, read_catalog
from py7zr.archiveinfo import SignatureHeader
from py7zr.helpers import calculate_crc32

pytestmark = pytest.mark.api


def _uint64(value: int) -> bytes:
    out = b""
    while value >= 0x80:
        out += bytes([(value & 0x7F) | 0x80])
        value >>= 7
    return out + bytes([value])


def _sign(inner: bytes, packed: bytes = b"") -> bytes:
    """Wrap a next-header body in a correctly CRC'd 32-byte signature header."""
    sig = SignatureHeader()
    sig.nextheaderofs = len(packed)
    sig.calccrc(len(inner), calculate_crc32(inner))
    out = io.BytesIO()
    sig.write(out)
    out.write(packed)
    out.write(inner)
    return out.getvalue()


def _name_only_header(name: str = "only_name.txt") -> bytes:
    """A plain header whose only file property is the mandatory name."""
    encoded_name = name.encode("utf-16-le") + b"\x00\x00"
    name_block = b"\x00" + encoded_name
    files_info = _uint64(1) + b"\x11" + _uint64(len(name_block)) + name_block + b"\x00"
    # HEADER, FILES_INFO, FilesInfo payload, header-level END
    return b"\x01" + b"\x05" + files_info + b"\x00"


def _encoded_header_with_crc(name: str = "trusted.txt") -> bytes:
    """A COPY-coded encoded header whose folder carries a matching CRC."""
    encoded_name = name.encode("utf-16-le") + b"\x00\x00"
    name_block = b"\x00" + encoded_name
    last_write = b"\x01\x00" + struct.pack("<Q", 133000000000000000)
    attributes = b"\x01\x00" + struct.pack("<I", 0x20)
    files_info = (
        _uint64(1)
        + b"\x11" + _uint64(len(name_block)) + name_block
        + b"\x14" + _uint64(len(last_write)) + last_write
        + b"\x15" + _uint64(len(attributes)) + attributes
        + b"\x00"
    )
    plain_header = b"\x01" + b"\x05" + files_info + b"\x00"

    digest = calculate_crc32(plain_header)
    size = len(plain_header)
    # PackInfo: packpos 0, one stream, one size, END.
    pack_info = b"\x06" + _uint64(0) + _uint64(1) + b"\x09" + _uint64(size) + b"\x00"
    # UnpackInfo: one simple COPY folder, unpack size, then a defined folder CRC.
    folder = _uint64(1) + b"\x01" + b"\x00"
    unpack_info = (
        b"\x07\x0b" + _uint64(1) + b"\x00" + folder
        + b"\x0c" + _uint64(size)
        + b"\x0a\x01" + struct.pack("<I", digest)
        + b"\x00"
    )
    encoded = b"\x17" + pack_info + unpack_info + b"\x00"
    # COPY coder: packed bytes are the decoded header itself.
    return _sign(encoded, packed=plain_header)


@pytest.fixture
def archive_path(tmp_path):
    def _make(encoded: bool, payload: bytes = b"hello world"):
        path = tmp_path / ("enc.7z" if encoded else "plain.7z")
        with SevenZipFile(path, "w") as archive:
            if not encoded:
                archive.set_encoded_header_mode(False)
            archive.writestr(payload, "member.txt")
        return path

    return _make


def test_plain_header_is_trusted(archive_path):
    catalog = read_catalog(archive_path(encoded=False))
    assert catalog.status == CatalogStatus.TRUSTED
    assert catalog.encoded_header is False
    assert catalog.is_trusted() and catalog.is_usable()
    assert catalog.names == ["member.txt"]
    entry = catalog.entries[0]
    assert entry.status == CatalogStatus.TRUSTED
    assert entry.uncompressed == len(b"hello world")
    assert entry.lastwritetime is not None
    assert entry.attributes is not None


def test_encoded_header_without_digest_is_partial(archive_path):
    # The default writer emits encoded headers without an inner folder digest.
    catalog = read_catalog(archive_path(encoded=True))
    assert catalog.encoded_header is True
    assert catalog.status == CatalogStatus.PARTIAL
    assert catalog.is_usable() and not catalog.is_trusted()
    # The directory is still fully listable.
    assert catalog.names == ["member.txt"]
    assert catalog.entries[0].status == CatalogStatus.PARTIAL


def test_encoded_header_with_inner_digest_is_trusted(tmp_path):
    path = tmp_path / "enc_crc.7z"
    path.write_bytes(_encoded_header_with_crc())
    catalog = read_catalog(path)
    assert catalog.encoded_header is True
    assert catalog.status == CatalogStatus.TRUSTED
    assert catalog.names == ["trusted.txt"]
    assert catalog.entries[0].lastwritetime is not None
    assert catalog.entries[0].attributes == 0x20


def test_missing_optional_metadata_is_partial(tmp_path):
    path = tmp_path / "name_only.7z"
    path.write_bytes(_sign(_name_only_header()))
    # Sanity check: the hand-built FilesInfo really parses and carries no
    # timestamp or attributes.
    catalog = read_catalog(path)
    assert catalog.status == CatalogStatus.PARTIAL
    assert catalog.names == ["only_name.txt"]
    entry = catalog.entries[0]
    assert entry.lastwritetime is None
    assert entry.attributes is None
    assert entry.status == CatalogStatus.PARTIAL


def test_corrupt_signature_raises_in_strict_mode(archive_path):
    raw = bytearray(archive_path(encoded=True).read_bytes())
    raw[8] ^= 0xFF  # break the signature-header CRC
    with pytest.raises(Bad7zFile):
        read_catalog(io.BytesIO(bytes(raw)))


def test_corrupt_signature_returns_corrupt_catalog(archive_path):
    raw = bytearray(archive_path(encoded=False).read_bytes())
    raw[8] ^= 0xFF
    catalog = read_catalog(io.BytesIO(bytes(raw)), strict=False)
    assert catalog.status == CatalogStatus.CORRUPT
    assert not catalog.is_usable()
    assert catalog.entries == []


def test_inner_digest_mismatch_never_succeeds(tmp_path):
    raw = bytearray(_encoded_header_with_crc())
    # Corrupt a byte of the packed (decoded-header) region only.  The outer
    # signature CRC stays valid, so the failure must come from the inner CRC.
    sig = SignatureHeader.retrieve(io.BytesIO(bytes(raw)))
    packed_end = 32 + sig.nextheaderofs
    raw[32 + 2] ^= 0xFF
    assert 32 < packed_end
    with pytest.raises(Bad7zFile):
        read_catalog(io.BytesIO(bytes(raw)))
    catalog = read_catalog(io.BytesIO(bytes(raw)), strict=False)
    assert catalog.status == CatalogStatus.CORRUPT
    assert not catalog.is_usable()


def test_not_a_7z_file(tmp_path):
    path = tmp_path / "junk.bin"
    path.write_bytes(b"this is definitely not a 7z archive")
    with pytest.raises(Bad7zFile):
        read_catalog(path)
    catalog = read_catalog(path, strict=False)
    assert catalog.status == CatalogStatus.CORRUPT


def test_accepts_open_file_object(archive_path):
    with open(archive_path(encoded=False), "rb") as handle:
        catalog = read_catalog(handle)
    assert catalog.names == ["member.txt"]
    assert catalog.status == CatalogStatus.TRUSTED


def test_catalog_iteration_and_length(tmp_path):
    path = tmp_path / "multi.7z"
    with SevenZipFile(path, "w") as archive:
        archive.set_encoded_header_mode(False)
        archive.writestr(b"member", "member.txt")
        archive.writestr(b"a", "a.txt")
        archive.writestr(b"bb", "b.txt")
    catalog = read_catalog(path)
    assert len(catalog) == 3
    assert [entry.filename for entry in catalog] == ["member.txt", "a.txt", "b.txt"]
    assert catalog.names == ["member.txt", "a.txt", "b.txt"]


def test_catalog_check_stays_within_memory_budget(tmp_path):
    psutil = pytest.importorskip("psutil")
    # 64 MiB of highly compressible content keeps the on-disk file tiny while
    # exercising a genuinely large uncompressed member.
    payload = b"\0" * (64 * 1024 * 1024)
    path = tmp_path / "big.7z"
    with SevenZipFile(path, "w") as archive:
        archive.writestr(payload, "big.bin")

    process = psutil.Process(os.getpid())
    baseline = process.memory_info().rss
    catalog = read_catalog(path)
    extra = process.memory_info().rss - baseline

    assert catalog.names == ["big.bin"]
    assert extra < 10 * 1024 * 1024
