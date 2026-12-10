"""Multi-track MP4 tag identity and fail-safe local rewrites.

Covers the archive scenario where several tracks carry same-name
``desc`` descriptions:

* a healthy targeted update only changes the selected track's list and
  leaves every other track's metadata bytes intact;
* track identity (tkhd track id / trak ordinal) is stable across
  repeated read/write cycles;
* an unverifiable adjacent-track boundary aborts the write with a
  Mutagen error and leaves the original file byte-for-byte unchanged.
"""

import hashlib
import os
import shutil
import struct

import pytest

from mutagen.mp4 import (
    MP4,
    MP4BoundaryError,
    MP4MetadataError,
)
from mutagen.mp4._atom import (
    Atom,
    Atoms,
    AtomBoundaryError,
    verify_bounds,
    verify_rewrite_bounds,
)

DATA_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "data")
TRUNCATED_64BIT = os.path.join(DATA_DIR, "truncated-64bit.mp4")


def _render_text_ilst(items):
    values = b""
    for key, text in items:
        data = Atom.render(
            b"data", struct.pack(">2I", 1, 0) + text.encode("utf-8"))
        name = key if isinstance(key, bytes) else key.encode("latin-1")
        values += Atom.render(name, data)
    return Atom.render(b"ilst", values)


def _render_meta(ilst):
    hdlr = Atom.render(
        b"hdlr", b"\x00" * 8 + b"mdirappl" + b"\x00" * 9)
    return Atom.render(b"meta", b"\x00\x00\x00\x00" + hdlr + ilst)


def _track_udta(description):
    return Atom.render(b"udta", _render_meta(
        _render_text_ilst([(b"desc", description)])))


def _tkhd(track_id):
    payload = (
        b"\x00\x00\x00\x00"
        + b"\x00" * 8
        + struct.pack(">I", track_id)
        + b"\x00" * 4
        + struct.pack(">I", 0)
        + b"\x00" * 8
        + b"\x00" * 8
        + b"\x00" * 36
        + struct.pack(">I", 0x00400000)
        + struct.pack(">I", 0)
    )
    assert len(payload) == 84
    return Atom.render(b"tkhd", payload)


def _mdhd(timescale, duration):
    payload = (b"\x00\x00\x00\x00" + b"\x00" * 8
               + struct.pack(">II", timescale, duration))
    return Atom.render(b"mdhd", payload)


def _hdlr(handler_type):
    return Atom.render(
        b"hdlr", b"\x00" * 8 + handler_type + b"\x00" * 12)


def _stco(offsets):
    payload = (b"\x00\x00\x00\x00"
               + struct.pack(">I", len(offsets))
               + b"".join(struct.pack(">I", offset) for offset in offsets))
    return Atom.render(b"stco", payload)


def _build_multitrack(path, target="目标轨道说明-A",
                      neighbor="相邻轨道摘要-B",
                      movie="影片级说明-M", with_track_udta=True):
    ftyp = Atom.render(
        b"ftyp", b"isom" + struct.pack(">I", 0x200) + b"isomiso2mp41")

    audio_stbl = Atom.render(b"stbl", _stco([0x1000]))
    mdia_audio = Atom.render(
        b"mdia", _mdhd(44100, 44100) + _hdlr(b"soun")
        + Atom.render(b"minf", audio_stbl))
    trak_audio = Atom.render(
        b"trak", _tkhd(1) + mdia_audio
        + (_track_udta(target) if with_track_udta else b""))

    video_stbl = Atom.render(b"stbl", _stco([0x1010, 0x1020]))
    mdia_video = Atom.render(
        b"mdia", _mdhd(24000, 24000) + _hdlr(b"vide")
        + Atom.render(b"minf", video_stbl))
    trak_video = Atom.render(
        b"trak", _tkhd(2) + mdia_video
        + (_track_udta(neighbor) if with_track_udta else b""))

    movie_udta = Atom.render(
        b"udta", _render_meta(_render_text_ilst([(b"desc", movie)])))
    moov = Atom.render(b"moov", trak_audio + trak_video + movie_udta)
    mdat = Atom.render(b"mdat", b"MEDIA-PAYLOAD" + b"\x00" * 64)

    with open(path, "wb") as handle:
        handle.write(ftyp + moov + mdat)
    return path


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _track_udta_raw(path, track_index):
    with open(path, "rb") as handle:
        atoms = Atoms(handle)
        trak = list(atoms[b"moov"].findall(b"trak"))[track_index]
        udta = trak[(b"udta",)]
        handle.seek(udta.offset)
        return handle.read(udta.length)


def test_track_identity_and_same_name_descriptions(tmp_path):
    path = str(tmp_path / "multi.mp4")
    _build_multitrack(path)

    mp4 = MP4(path)
    assert [(t.index, t.track_id, t.identity) for t in mp4.tracks] == [
        (0, 1, 1), (1, 2, 2)]
    assert mp4.tracks[0].tags["desc"] == ["目标轨道说明-A"]
    assert mp4.tracks[1].tags["desc"] == ["相邻轨道摘要-B"]
    # The movie-level list shares the same key but is a distinct record.
    assert mp4.tags["desc"] == ["影片级说明-M"]

    for _ in range(5):
        reopened = MP4(path)
        assert reopened.tracks[0].tags["desc"] == ["目标轨道说明-A"]
        assert reopened.tracks[1].tags["desc"] == ["相邻轨道摘要-B"]


def test_targeted_update_preserves_other_tracks(tmp_path):
    path = str(tmp_path / "multi.mp4")
    _build_multitrack(path)
    neighbor_before = _track_udta_raw(path, 1)

    mp4 = MP4(path)
    target = mp4.get_track(1)  # tkhd track id 1 == first trak
    assert target.index == 0 and target.track_id == 1
    target.tags["desc"] = ["目标轨道说明-A-已更新"]
    target.save(padding=lambda info: 0)

    reopened = MP4(path)
    assert reopened.tracks[0].tags["desc"] == ["目标轨道说明-A-已更新"]
    assert reopened.tracks[1].tags["desc"] == ["相邻轨道摘要-B"]
    assert reopened.tags["desc"] == ["影片级说明-M"]
    assert [(t.index, t.track_id) for t in reopened.tracks] == [
        (0, 1), (1, 2)]

    neighbor_after = _track_udta_raw(path, 1)
    assert neighbor_before == neighbor_after


def test_repeated_read_write_keeps_identity_and_neighbor(tmp_path):
    path = str(tmp_path / "multi.mp4")
    _build_multitrack(path)

    for value in ["目标-v2", "目标-v3", "目标-v4"]:
        mp4 = MP4(path)
        mp4.update_track(1, "desc", value, padding=lambda info: 0)

        reopened = MP4(path)
        assert [(t.index, t.track_id) for t in reopened.tracks] == [
            (0, 1), (1, 2)]
        assert reopened.tracks[0].tags["desc"] == [value]
        assert reopened.tracks[1].tags["desc"] == ["相邻轨道摘要-B"]
        assert reopened.tags["desc"] == ["影片级说明-M"]


def test_create_track_metadata_when_absent(tmp_path):
    path = str(tmp_path / "no-track-tags.mp4")
    _build_multitrack(path, with_track_udta=False)

    mp4 = MP4(path)
    assert [t.tags for t in mp4.tracks] == [None, None]

    mp4.update_track(1, "desc", ["新建轨道说明"], padding=lambda info: 0)
    reopened = MP4(path)
    assert reopened.tracks[0].tags["desc"] == ["新建轨道说明"]
    assert reopened.tracks[1].tags is None

    reopened.update_track(1, "desc", ["再次更新"], padding=lambda info: 0)
    again = MP4(path)
    assert again.tracks[0].tags["desc"] == ["再次更新"]


def test_damaged_neighbor_boundary_fails_and_preserves_bytes(tmp_path):
    path = str(tmp_path / "damaged.mp4")
    _build_multitrack(path, target="损坏档目标-A", neighbor="损坏档相邻-B")

    # Inflate the adjacent track's parsed 'desc' atom beyond EOF while
    # leaving the outer boxes and the target track untouched.
    with open(path, "r+b") as handle:
        atoms = Atoms(handle)
        adjacent = list(atoms[b"moov"].findall(b"trak"))[1]
        desc_atom = adjacent[(b"udta",)][(b"meta",)][(b"ilst",)][(b"desc",)]
        handle.seek(desc_atom.offset)
        declared, _name = struct.unpack(">I4s", handle.read(8))
        handle.seek(desc_atom.offset)
        handle.write(struct.pack(">I", declared + 100000))

    original_digest = _sha256(path)

    # The healthy target is still readable and stably identified.
    mp4 = MP4(path)
    assert mp4.tracks[0].tags["desc"] == ["损坏档目标-A"]
    assert mp4.tracks[1].track_id == 2
    assert mp4.tracks[1].tags is None
    assert isinstance(mp4.tracks[1].tags_error, MP4MetadataError)

    with pytest.raises(MP4BoundaryError) as excinfo:
        mp4.update_track(1, "desc", ["不应写入"])
    assert "trak[1]" in str(excinfo.value)

    assert _sha256(path) == original_digest

    # The same pre-write gate guards the movie-level MP4Tags.save path;
    # the desync above can hide the later movie udta from the lenient
    # tree walk, so exercise the shared verification entry directly.
    from mutagen.mp4 import _verify_writable_layout
    with open(path, "rb") as handle:
        atoms = Atoms(handle)
        with pytest.raises(MP4BoundaryError):
            _verify_writable_layout(atoms, handle)
    assert _sha256(path) == original_digest

    # The failed attempts did not disturb the readable target.
    assert MP4(path).tracks[0].tags["desc"] == ["损坏档目标-A"]


def test_physical_truncation_fails_without_writing(tmp_path):
    path = str(tmp_path / "truncated-trak.mp4")
    _build_multitrack(path)

    with open(path, "r+b") as handle:
        atoms = Atoms(handle)
        adjacent = list(atoms[b"moov"].findall(b"trak"))[1]
        handle.truncate(adjacent.offset + adjacent.length - 40)

    original_digest = _sha256(path)

    # Parsing the truncated container raises a mutagen error either at
    # open or at save; in every case no mutation may reach the file.
    with pytest.raises(Exception):
        mp4 = MP4(path)
        mp4.update_track(0, "desc", ["x"])
    assert _sha256(path) == original_digest


def test_boundary_verifier_scope_and_real_truncated_fixture(tmp_path):
    # The shipped partial fixture has an intact two-track moov tree but
    # an over-declared trailing 64-bit mdat. A metadata-only rewrite
    # must keep working (historical tolerance of partial media), while
    # the strict whole-file verifier still reports the media overrun.
    path = str(tmp_path / "truncated-64bit.mp4")
    shutil.copy(TRUNCATED_64BIT, path)
    file_size = os.path.getsize(path)

    with open(path, "rb") as handle:
        atoms = Atoms(handle)
        verify_rewrite_bounds(atoms, file_size)  # must not raise
        with pytest.raises(AtomBoundaryError):
            verify_bounds(atoms, file_size)

    # Saving a track list on this fixture exercises the scoped gate and
    # the real co64 offset maintenance without touching the short mdat.
    mp4 = MP4(path)
    assert [(t.index, t.track_id) for t in mp4.tracks] == [(0, 1), (1, 2)]
    mp4.update_track(1, "desc", ["归档轨说明"], padding=lambda info: 0)
    reopened = MP4(path)
    assert reopened.tracks[0].tags["desc"] == ["归档轨说明"]
    assert reopened.tracks[1].tags is None
