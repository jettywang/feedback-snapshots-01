import gzip
import json
import os
import pathlib
import tarfile
import time

import pytest

from tools.log_attribution.archive_gen import build_archive
from tools.log_attribution.archive_probe import (
    ArchiveUnreadable,
    describe_object,
    find_records,
    read_records,
)
from tools.log_attribution.investigate import build_report


@pytest.fixture
def archive(tmp_path):
    return pathlib.Path(build_archive(str(tmp_path / "generated")))


def _objects(directory):
    return [
        describe_object(os.path.join(str(directory), name))
        for name in sorted(os.listdir(str(directory)))
        if os.path.isfile(os.path.join(str(directory), name))
    ]


def test_archive_layout(archive):
    assert sorted(os.listdir(str(archive))) == [
        "recovered",
        "security-2026-11-23-0800-transfer.log.gz",
        "security.2026-11-23_07-50-00_000000.log.gz",
        "security.log",
    ]


def test_normal_products_are_real_loguru_gzip(archive):
    product = archive / "security-2026-11-23-0800-transfer.log.gz"
    with gzip.open(str(product), "rt", encoding="utf8") as file:
        assert "SEC-4731" in file.read()
    assert product.read_bytes()[:2] == b"\x1f\x8b"


def test_object_names_are_only_clues(archive):
    """The 07:50 product names a 07:50 window but the records inside start at 07:50 only."""
    named = archive / "security.2026-11-23_07-50-00_000000.log.gz"
    member, records = read_records(str(named))
    assert member == "security.2026-11-23_07-50-00_000000.log"
    assert records[0]["timestamp"].isoformat() == "2026-11-23T07:50:00+00:00"
    assert records[-1]["timestamp"].isoformat() == "2026-11-23T07:59:00+00:00"


def test_similar_event_is_not_confused(archive):
    objects = _objects(archive)
    assert [obj["name"] for obj in find_records(objects, "SEC-4731")] == [
        "security-2026-11-23-0800-transfer.log.gz"
    ]
    assert [obj["name"] for obj in find_records(objects, "SEC-47311")] == [
        "security.2026-11-23_07-50-00_000000.log.gz"
    ]


def test_renamed_transfer_keeps_embedded_identity(archive):
    transfer = next(obj for obj in _objects(archive) if obj["path"].endswith("transfer.log.gz"))
    assert transfer["embedded_name"] == "security.2026-11-23_08-00-00_000000.log"


def test_unreadable_object_is_preserved_not_empty(tmp_path):
    broken = tmp_path / "broken.log.gz"
    broken.write_bytes(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\x00" * 8)
    with pytest.raises(ArchiveUnreadable):
        read_records(str(broken))
    description = describe_object(str(broken))
    assert description["readable"] is False
    assert description["records"] == []
    assert description["reason"]


def test_report_attributes_and_marks_unknown_range(archive):
    report = build_report(str(archive), "SEC-4731")
    attribution = report["attribution"]
    assert attribution["object"] == "security-2026-11-23-0800-transfer.log.gz"
    assert attribution["objects"] == ["security-2026-11-23-0800-transfer.log.gz"]
    assert attribution["confidence"] == "confirmed"
    assert attribution["verdict"] == "attributed"
    assert attribution["basis"] == "parsed-records"
    assert report["known_span"]["first"] == "2026-11-23T07:50:00+00:00"
    assert len(report["unknown_ranges"]) == 1
    unknown = report["unknown_ranges"][0]
    assert unknown["object"] == "recovered/recovered-phase1.log.gz"
    assert unknown["embedded_name"] == "security.2026-11-23_07-40-00_000000.log"
    assert unknown["expected_range"]["first"] == "2026-11-23T07:40:00+00:00"
    assert unknown["expected_range"]["last"] == "2026-11-23T07:50:00+00:00"


def test_report_keeps_unknown_range_when_event_only_lives_there(archive):
    """If the record is plausibly in the unreadable object, answer must not be 'absent'."""
    report = build_report(str(archive), "SEC-1722")
    assert report["attribution"]["confidence"] == "unknown"
    assert report["attribution"]["verdict"] == "unknown"
    assert report["attribution"]["note"]
    assert report["unknown_ranges"]
    assert report["unknown_ranges"][0]["reason"]


def test_misleading_name_does_not_change_attribution(archive, tmp_path):
    """Copy the 08:00 product under a 07:50 name; records must still decide."""
    import shutil

    misleading = tmp_path / "misleading"
    misleading.mkdir()
    shutil.copy(
        str(archive / "security-2026-11-23-0800-transfer.log.gz"),
        str(misleading / "security.2026-11-23_07-50-00_000000.log.gz"),
    )
    shutil.copy(str(archive / "security.log"), str(misleading / "security.log"))
    report = build_report(str(misleading), "SEC-4731")
    assert report["attribution"]["object"] == "security.2026-11-23_07-50-00_000000.log.gz"
    described = next(obj for obj in report["objects"] if obj["records"])
    assert described["embedded_name"] == "security.2026-11-23_08-00-00_000000.log"


@pytest.fixture
def mangled_tar(tmp_path):
    """A real tar.gz product saved under a plain .gz name; bytes must decide, not the name."""
    import tarfile

    source = tmp_path / "member.log"
    source.write_text("2026-11-23 08:07:00.000 +00:00|INFO|event=SEC-4731|payload\n")
    path = tmp_path / "misnamed.log.gz"
    with tarfile.open(str(path), "w:gz") as archive:
        archive.add(str(source), "member.log")
    return path


def test_container_is_detected_from_bytes(mangled_tar):
    member, records = read_records(str(mangled_tar))
    assert member == "member.log"
    assert [record["event"] for record in records] == ["SEC-4731"]
