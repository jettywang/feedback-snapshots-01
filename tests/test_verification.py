import gc
import hashlib
import os
import random
import shutil
import threading
import time
import zlib

import pytest

import py7zr
from py7zr.exceptions import CrcError

KiB = 1024
MiB = 1024 * 1024

# one solid folder with three members of different sizes,
# plus one member in its own independent folder (written in append mode).
SOLID_MEMBERS = ["a_small.bin", "b_mid.bin", "c_big.bin"]
INDEPENDENT_MEMBER = "d_single.bin"
ALL_MEMBERS = SOLID_MEMBERS + [INDEPENDENT_MEMBER]


def make_payloads():
    rng = random.Random(20261208)
    return {
        "a_small.bin": rng.randbytes(64 * KiB),
        "b_mid.bin": rng.randbytes(1 * MiB + 7),
        "c_big.bin": rng.randbytes(3 * MiB + 13),
        "d_single.bin": rng.randbytes(128 * KiB),
    }


def build_archive(path, payloads):
    """Write the solid members into one folder, then the independent member
    into a second folder via append mode."""
    with py7zr.SevenZipFile(path, "w") as archive:
        for name in SOLID_MEMBERS:
            archive.writestr(payloads[name], name)
    with py7zr.SevenZipFile(path, "a") as archive:
        archive.writestr(payloads[INDEPENDENT_MEMBER], INDEPENDENT_MEMBER)


def corrupt_solid_group_tail(archive_path):
    """Damage the packed data of the first (solid) folder near its end, so only
    the last member of the group is affected."""
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        start = archive.pack_data_start
        group_size = archive.header.main_streams.packinfo.packsizes[0]
    with open(archive_path, "r+b") as fp:
        fp.seek(start + group_size - 100)
        block = fp.read(50)
        fp.seek(start + group_size - 100)
        fp.write(bytes(b ^ 0xFF for b in block))


@pytest.fixture
def payloads():
    return make_payloads()


@pytest.fixture
def archive_path(tmp_path, payloads):
    path = tmp_path / "mixed.7z"
    build_archive(path, payloads)
    return path


@pytest.fixture
def corrupt_archive_path(tmp_path, payloads, archive_path):
    path = tmp_path / "mixed_corrupt.7z"
    shutil.copy(archive_path, path)
    corrupt_solid_group_tail(path)
    return path


@pytest.mark.api
def test_fixture_layout(archive_path):
    # the fixture really is one solid folder of three members plus an
    # independent folder of one member.
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        folders = archive.header.main_streams.unpackinfo.folders
        assert len(folders) == 2
        assert [f.filename for f in folders[0].files] == SOLID_MEMBERS
        assert folders[0].solid
        assert [f.filename for f in folders[1].files] == [INDEPENDENT_MEMBER]
        assert not folders[1].solid
        assert archive.verification_report is None


@pytest.mark.api
def test_extract_one_member_leaves_tail_unverified(tmp_path, archive_path, payloads):
    # 只取一项: extracting only the first member of the solid group verifies
    # that member alone; the rest of the group stays unverified.
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        archive.extract(path=tmp_path, targets=["a_small.bin"])
        report = archive.verification_report
    assert report is not None
    assert report.verified == ("a_small.bin",)
    assert report.unverified == ("b_mid.bin", "c_big.bin", "d_single.bin")
    assert not report.complete
    assert report.is_verified("a_small.bin")
    assert not report.is_verified("c_big.bin")
    extracted = tmp_path.joinpath("a_small.bin").read_bytes()
    assert hashlib.sha256(extracted).hexdigest() == hashlib.sha256(payloads["a_small.bin"]).hexdigest()


@pytest.mark.api
def test_extract_middle_member_verifies_streamed_prefix(tmp_path, archive_path):
    # members decompressed on the way to a target are CRC-checked, so they
    # count as verified; members beyond the target do not.
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        archive.extract(path=tmp_path, targets=["b_mid.bin"])
        report = archive.verification_report
    assert report.verified == ("a_small.bin", "b_mid.bin")
    assert report.unverified == ("c_big.bin", "d_single.bin")


@pytest.mark.api
def test_extract_independent_folder_only(tmp_path, archive_path):
    # the independent folder is a separate compression group: extracting its
    # member verifies it without touching the solid group.
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        archive.extract(path=tmp_path, targets=["d_single.bin"])
        report = archive.verification_report
    assert report.verified == ("d_single.bin",)
    assert report.unverified == tuple(SOLID_MEMBERS)
    assert report.complete is False


@pytest.mark.api
def test_read_members_one_by_one(tmp_path, archive_path, payloads):
    # 逐项读取: reading members one by one (resetting between passes) verifies
    # every member exactly when its group is consumed up to it; the union of
    # all passes covers the whole archive.
    accumulated = set()
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        for name in ALL_MEMBERS:
            archive.reset()
            assert archive.verification_report is None
            archive.extract(path=tmp_path, targets=[name])
            report = archive.verification_report
            assert report.is_verified(name)
            for verified_name in report.verified:
                # every member reported verified matches its stored CRC.
                info = archive.getinfo(verified_name)
                assert info.crc32 == zlib.crc32(payloads[verified_name])
            extracted = tmp_path.joinpath(name).read_bytes()
            assert hashlib.sha256(extracted).hexdigest() == hashlib.sha256(payloads[name]).hexdigest()
            accumulated |= set(report.verified)
    assert accumulated == set(ALL_MEMBERS)


@pytest.mark.api
def test_full_check_verifies_everything(tmp_path, archive_path):
    # 完整检查: testzip and extractall both consume every group completely.
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        assert archive.testzip() is None
        report = archive.verification_report
        assert report.complete
        assert report.verified == tuple(ALL_MEMBERS)
        assert report.unverified == ()
        archive.reset()
        archive.extractall(path=tmp_path)
        assert archive.verification_report.complete


@pytest.mark.api
def test_corrupt_group_cannot_pose_as_verified(tmp_path, corrupt_archive_path, payloads):
    # 坏组不能冒充成功交付: extracting only the intact head of a group whose
    # last member is damaged succeeds, but the damaged member is reported
    # unverified, never as delivered.
    with py7zr.SevenZipFile(corrupt_archive_path, "r") as archive:
        archive.extract(path=tmp_path, targets=["a_small.bin"])
        report = archive.verification_report
        assert report.verified == ("a_small.bin",)
        assert "c_big.bin" in report.unverified
        assert not report.is_verified("c_big.bin")
        assert not report.complete
        # the intact head member is still delivered correctly.
        extracted = tmp_path.joinpath("a_small.bin").read_bytes()
        assert hashlib.sha256(extracted).hexdigest() == hashlib.sha256(payloads["a_small.bin"]).hexdigest()


@pytest.mark.api
def test_corrupt_member_raises_when_reached(tmp_path, corrupt_archive_path):
    # extracting the damaged member itself fails loudly, and the report still
    # shows exactly which members were verified before the failure.
    with py7zr.SevenZipFile(corrupt_archive_path, "r") as archive:
        with pytest.raises(CrcError):
            archive.extract(path=tmp_path, targets=["c_big.bin"])
        report = archive.verification_report
        assert report.verified == ("a_small.bin", "b_mid.bin")
        assert "c_big.bin" in report.unverified
        assert not report.complete


@pytest.mark.api
def test_full_check_detects_corrupt_group(corrupt_archive_path):
    # a full check names the damaged member; everything before it (and the
    # independent folder) is known-good, the damaged member is not.
    with py7zr.SevenZipFile(corrupt_archive_path, "r") as archive:
        assert archive.testzip() == "c_big.bin"
        report = archive.verification_report
        assert report.verified == ("a_small.bin", "b_mid.bin", "d_single.bin")
        assert report.unverified == ("c_big.bin",)
        assert not report.complete


@pytest.mark.files
def test_empty_stream_members_are_vacuously_verified(tmp_path):
    # directories carry no stream data: they count as verified even when the
    # rest of their group is left unconsumed. test_1.7z holds the directory
    # "scripts" ahead of regular files in one solid group.
    testdata = os.path.join(os.path.dirname(__file__), "data")
    with py7zr.SevenZipFile(os.path.join(testdata, "test_1.7z"), "r") as archive:
        archive.extract(path=tmp_path, targets=["setup.cfg"])
        report = archive.verification_report
        assert report.verified == ("scripts", "scripts/py7zr", "setup.cfg")
        assert report.unverified == ("setup.py",)
        assert not report.complete


@pytest.mark.api
@pytest.mark.slow
def test_partial_extract_memory_bounded(tmp_path):
    # 32 MiB healthy solid group; extracting only the small tail member must
    # stream the rest of the group without buffering it: peak extra RSS
    # stays within 16 MiB.
    import psutil

    group_payloads = {
        "big1.bin": os.urandom(15 * MiB),
        "big2.bin": os.urandom(16 * MiB),
        "small.bin": os.urandom(1 * MiB),
    }
    path = tmp_path / "big32.7z"
    with py7zr.SevenZipFile(path, "w") as archive:
        for name, data in group_payloads.items():
            archive.writestr(data, name)

    process = psutil.Process()
    gc.collect()
    baseline = process.memory_info().rss
    peak = [baseline]
    stop = threading.Event()

    def poll():
        while not stop.is_set():
            peak[0] = max(peak[0], process.memory_info().rss)
            time.sleep(0.002)

    watcher = threading.Thread(target=poll)
    watcher.start()
    try:
        with py7zr.SevenZipFile(path, "r") as archive:
            archive.extract(path=tmp_path, targets=["small.bin"])
            report = archive.verification_report
    finally:
        stop.set()
        watcher.join()
    extra = peak[0] - baseline
    assert extra <= 16 * MiB, f"partial extraction used {extra / MiB:.1f} MiB extra memory"
    # the whole group ends up verified: the small member was extracted and the
    # rest was CRC-checked while streaming through.
    assert report.verified == ("big1.bin", "big2.bin", "small.bin")
    assert report.complete
    extracted = tmp_path.joinpath("small.bin").read_bytes()
    assert hashlib.sha256(extracted).hexdigest() == hashlib.sha256(group_payloads["small.bin"]).hexdigest()
