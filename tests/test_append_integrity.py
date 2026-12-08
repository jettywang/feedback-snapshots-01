"""Appending must be refused when the existing container is not in a clean,
appendable state. A previous write can leave a file whose header and schema
are still readable but whose final block is incomplete; blindly appending to
such a file produces something that cannot be read back. These tests cover the
three relevant end states and make sure a rejected append never mutates the
original file.
"""

import hashlib

import pytest

import fastavro
from fastavro._write_common import _validate_appendable


SCHEMA = {
    "type": "record",
    "name": "AppendIntegrity",
    "fields": [
        {"name": "id", "type": "int"},
        {"name": "label", "type": "string"},
    ],
}


def _records(count):
    return [{"id": index, "label": f"label-{index}"} for index in range(count)]


def _write(path, records, codec="null"):
    with open(path, "wb") as fo:
        fastavro.writer(fo, SCHEMA, records, codec=codec)


def _digest(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fo:
        for chunk in iter(lambda: fo.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


@pytest.fixture(params=["null", "deflate"])
def codec(request):
    return request.param


@pytest.fixture
def valid_file(tmp_path, codec):
    path = tmp_path / f"valid-{codec}.avro"
    _write(str(path), _records(200), codec=codec)
    return path


def _assert_append_rejected(path):
    size_before = path.stat().st_size
    digest_before = _digest(path)

    with pytest.raises(ValueError, match="cannot append"):
        with open(path, "a+b") as fo:
            fastavro.writer(fo, None, [{"id": 999, "label": "new"}])

    assert path.stat().st_size == size_before
    assert _digest(path) == digest_before


def test_append_rejected_after_trailing_non_record_bytes(valid_file):
    """A complete final block followed by extra bytes is not appendable."""
    with open(valid_file, "r+b") as fo:
        fo.seek(0, 2)
        fo.write(b"\x05not-a-real-block")

    _assert_append_rejected(valid_file)


def test_append_rejected_with_half_sync_marker(valid_file):
    """Truncating inside the final 16-byte sync marker leaves half a marker."""
    with open(valid_file, "r+b") as fo:
        fo.truncate(valid_file.stat().st_size - 8)

    _assert_append_rejected(valid_file)


def test_append_rejected_when_final_block_incomplete(valid_file):
    """Truncating into the final block payload must also be rejected."""
    with open(valid_file, "r+b") as fo:
        fo.truncate(valid_file.stat().st_size - 40)

    _assert_append_rejected(valid_file)


def test_valid_file_appends_and_reads_back_both_batches(valid_file):
    """A clean file must still append, and old plus new records must read."""
    original = _records(200)
    new_records = [{"id": 1000, "label": "appended"}]

    with open(valid_file, "a+b") as fo:
        fastavro.writer(fo, None, new_records)

    with open(valid_file, "rb") as fo:
        read_back = list(fastavro.reader(fo))

    assert read_back == original + new_records


def test_header_only_file_is_appendable(tmp_path):
    """A valid file that contains no blocks ends right after the header."""
    path = tmp_path / "empty.avro"
    _write(str(path), [])

    with open(path, "a+b") as fo:
        fastavro.writer(fo, None, [{"id": 3, "label": "only-record"}])

    with open(path, "rb") as fo:
        assert list(fastavro.reader(fo)) == [{"id": 3, "label": "only-record"}]


def test_validator_accepts_multi_block_file(tmp_path):
    """The scan must walk every block, not just the first one."""
    path = tmp_path / "multi.avro"
    with open(path, "wb") as fo:
        fastavro.writer(
            fo, SCHEMA, _records(5000), codec="deflate", sync_interval=256
        )

    with open(path, "rb") as fo:
        avro_reader = fastavro.reader(fo)
        # Must not raise and must leave the stream at the end.
        _validate_appendable(avro_reader)
        end = fo.seek(0, 2)
        assert fo.tell() == end
