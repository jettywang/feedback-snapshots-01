# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Tests for the backup comparison / canonical-name deduplication tool."""

from __future__ import annotations

import gc
import json
import struct
import time
import tracemalloc
from pathlib import Path

import pytest

import dns.exception
import dns.name
import dns.archivecompare as ac


# ---------------------------------------------------------------------------
# Wire builders (the archive stores length-prefixed DNS wire messages).
# ---------------------------------------------------------------------------


def name_wire(text: str) -> bytes:
    return dns.name.from_text(text).to_wire()


def rr(
    owner: bytes,
    rdtype: int = 1,
    rdclass: int = 1,
    ttl: int = 60,
    rdata: bytes = b"\x01\x02\x03\x04",
) -> bytes:
    return owner + struct_pack_rr_header(rdtype, rdclass, ttl, len(rdata)) + rdata


def struct_pack_rr_header(rdtype: int, rdclass: int, ttl: int, rdlen: int) -> bytes:
    return struct.pack("!HHIH", rdtype, rdclass, ttl, rdlen)


def message(rows: list[bytes], message_id: int = 0x1234, flags: int = 0x8180) -> bytes:
    return struct.pack("!HHHHHH", message_id, flags, 0, len(rows), 0, 0) + b"".join(
        rows
    )


def response_with_question(
    qname: str, answer_owner: bytes, rdata: bytes = b"\x01\x02\x03\x04"
) -> bytes:
    """Build a response whose answer owner is compressed to the question."""
    question = name_wire(qname) + struct.pack("!HH", 1, 1)
    answer = rr(answer_owner, rdata=rdata)
    header = struct.pack("!HHHHHH", 0x2222, 0x8180, 1, 1, 0, 0)
    return header + question + answer


def story_corpus() -> tuple[bytes, list[bytes], dns.name.Name]:
    """The reported incident corpus.

    A healthy mixed-case ``dup.example.`` record is followed by a name whose
    tail terminator was lost.  A lenient standalone name decode lets the RR
    type's high zero byte terminate the name and reproduces the collision
    with the previous record; the strict archive comparison must reject it.
    """
    previous_name = dns.name.from_text("Dup.Example.")
    previous_wire = previous_name.to_wire()

    healthy_previous = message([rr(previous_wire)], message_id=1)
    healthy_case_variants = [
        message([rr(name_wire("dup.example."))], message_id=2),
        message([rr(name_wire("DUP.EXAMPLE."))], message_id=3),
    ]
    # The bad record keeps every label but loses the final root zero octet.
    bad_missing_root = message([rr(previous_wire[:-1])], message_id=4)
    # A name cut off in the middle of its last label at the message end.
    bad_truncated_tail = (
        struct.pack("!HHHHHH", 5, 0x8180, 0, 1, 0, 0) + b"\x03dup\x07example\x03com"
    )
    # An over-long label swallows the following framing bytes.
    bad_long_label = message([rr(b"\x0aabc" + b"\x00")], message_id=6)
    healthy_after = message(
        [rr(name_wire("independent.after."), rdata=b"\x09\x08\x07\x06")],
        message_id=7,
    )
    messages = [
        healthy_previous,
        *healthy_case_variants,
        bad_missing_root,
        bad_truncated_tail,
        bad_long_label,
        healthy_after,
    ]
    return ac.build_archive(messages), messages, previous_name


# ---------------------------------------------------------------------------
# Healthy canonical equality and ordering stay on the Name rules.
# ---------------------------------------------------------------------------


def test_case_variant_names_are_equal_and_share_canonical_key() -> None:
    names = [
        dns.name.from_text("Archive.Dup.Example."),
        dns.name.from_text("archive.dup.example."),
        dns.name.from_text("ARCHIVE.DUP.EXAMPLE."),
        dns.name.from_text("ArChIvE.dUp.ExAmPlE."),
    ]
    canonical = ac.canonical_key(names[0])
    for other in names[1:]:
        assert other == names[0]
        assert hash(other) == hash(names[0])
        assert ac.canonical_key(other) == canonical
        assert ac.canonical_text(other) == "archive.dup.example."
    # Relativity is part of the contract: a missing trailing dot differs.
    relative = dns.name.from_text("archive.dup.example", None)
    assert relative != names[0]
    assert ac.canonical_key(relative) != canonical


def test_canonical_ordering_matches_name_order_not_text_order() -> None:
    # Text/lower-case string ordering would put "a.org." before "b.com.";
    # DNSSEC Name ordering compares the root-side labels first and puts
    # "b.com." (com < org) first.
    a_org = dns.name.from_text("a.org.")
    b_com = dns.name.from_text("b.com.")
    records = [
        ac.NamedAnswer(a_org, ac.SourceRange("t", -1, -1, -1, "a-org"), "x"),
        ac.NamedAnswer(b_com, ac.SourceRange("t", -1, -1, -1, "b-com"), "y"),
    ]
    report = ac.compare_named_records(records, source="order")
    assert [group.canonical_name for group in report.groups] == [
        "b.com.",
        "a.org.",
    ]
    assert [group.name for group in report.groups] == sorted([a_org, b_com])


def test_canonical_key_agrees_with_name_equality_for_pairs() -> None:
    samples = [
        "a.example.",
        "A.Example.",
        "b.example.",
        "a.example.org.",
        "www.a.example.",
        "a.example",
        "root.",
        ".",
    ]
    names = [dns.name.from_text(text) for text in samples]
    for left in names:
        for right in names:
            assert (ac.canonical_key(left) == ac.canonical_key(right)) == (
                left == right
            )


# ---------------------------------------------------------------------------
# The incident: a missing-tail name must not enter comparison or dedup.
# ---------------------------------------------------------------------------


def test_naive_name_decode_reproduces_the_collision_trap() -> None:
    _archive, _messages, previous = story_corpus()
    bad_owner_without_root = previous.to_wire()[:-1]
    # Parsing the dangling name together with the following RR header bytes
    # lets the type's high zero byte act as the missing root terminator.
    swallowed = bad_owner_without_root + b"\x00\x01"
    decoded, consumed = dns.name.from_wire(swallowed, 0)
    assert decoded == previous
    assert consumed == len(previous.to_wire())


def test_story_corpus_groups_healthy_names_and_quarantines_bad_tails() -> None:
    archive, _messages, previous = story_corpus()
    report = ac.compare_archive(archive, source="story")

    assert report.accepted_records == 4
    assert report.total_records == 7
    assert len(report.groups) == 2

    dup_group = next(
        group for group in report.groups if group.canonical_name == "dup.example."
    )
    assert dup_group.count == 3
    assert all(member.digest for member in dup_group.members)
    # The three healthy source ranges are the three case-variant frames.
    assert [member.source_range.answer_index for member in dup_group.members] == [
        0,
        0,
        0,
    ]
    locators = [member.source_range.locator for member in dup_group.members]
    assert all(locator.startswith("story@") for locator in locators)
    assert len(set(locators)) == 3
    # The healthy previous record is attributed at its real archive range:
    # 2-byte frame prefix + 12-byte message header before the answer RR.
    previous_rr_length = len(rr(previous.to_wire()))
    expected_previous_locator = f"story@{2 + 12}+{previous_rr_length}#answer0"
    assert expected_previous_locator in locators

    after_group = next(
        group for group in report.groups if group.canonical_name == "independent.after."
    )
    assert after_group.count == 1

    assert len(report.failures) == 3
    reasons = {failure.reason for failure in report.failures}
    assert "incomplete-name-tail" in reasons
    # Every failure is bound to a concrete source answer range.
    for failure in report.failures:
        rng = failure.source_range
        assert rng.locator
        assert rng.answer_index == 0
        assert rng.offset >= 0
        assert "cannot be decoded as a complete name/RR boundary" in failure.detail

    # No quarantined range or digest leaks into a canonical group.
    group_locators = {
        member.source_range.locator
        for group in report.groups
        for member in group.members
    }
    for failure in report.failures:
        assert failure.source_range.locator not in group_locators


def test_truncated_name_at_end_raises_name_truncated() -> None:
    truncated = b"\x03dup\x07example\x03com"
    with pytest.raises(dns.name.NameTruncated, match="incomplete DNS name") as exc_info:
        dns.name.from_wire(truncated, 0)
    assert isinstance(exc_info.value, dns.exception.FormError)

    # The enriched exception remains a plain FormError for older callers.
    with pytest.raises(dns.exception.FormError):
        dns.name.from_wire(b"\x03foo\xc0", 0)


@pytest.mark.parametrize(
    "bad_owner",
    [
        b"\x03dup\x07example\x03com",  # missing terminator at buffer end
        b"\x0aabc\x00",  # declared label longer than its body
        b"\x41foo",  # unknown label type
        b"\x03foo\xc0",  # compression pointer low octet missing
        b"\xc0\x0c",  # pointer targets the owner position itself (forward)
    ],
)
def test_each_malformed_name_is_isolated_and_later_records_survive(
    bad_owner: bytes,
) -> None:
    bad_frame = message([rr(bad_owner)], message_id=9)
    good_frame = message([rr(name_wire("survives.after."))], message_id=10)
    archive = ac.build_archive([bad_frame, good_frame])
    report = ac.compare_archive(archive, source="param")

    assert len(report.failures) == 1
    failure = report.failures[0]
    assert failure.source_range.locator.startswith("param@")
    assert failure.stage in {"owner-name", "rr-framing"}
    assert len(report.groups) == 1
    assert report.groups[0].canonical_name == "survives.after."
    assert report.accepted_records == 1


def test_truncated_archive_framing_is_attributed_to_incomplete_frame(
    tmp_path: Path,
) -> None:
    good = message([rr(name_wire("first.example."))], message_id=1)
    second = message([rr(name_wire("second.example."))], message_id=2)
    archive = ac.build_archive([good, second])
    # Lose the last 5 bytes of the final frame payload.
    truncated_blob = archive[:-5]
    report = ac.compare_archive(truncated_blob, source="trunc.bin")
    assert len(report.failures) == 1
    failure = report.failures[0]
    assert failure.stage == "archive-framing"
    assert failure.reason == "truncated-frame"
    assert failure.source_range.locator.endswith("#truncated-frame")
    # The complete first frame still produced its group.
    assert [group.canonical_name for group in report.groups] == ["first.example."]

    # A lone trailing length-prefix byte is also a framing failure.
    prefix_only = ac.build_archive([good]) + b"\x00"
    report_prefix = ac.compare_archive(prefix_only, source="prefix.bin")
    assert report_prefix.failures[0].reason == "truncated-length-prefix"
    assert report_prefix.groups[0].canonical_name == "first.example."


# ---------------------------------------------------------------------------
# Order independence of summaries and attribution.
# ---------------------------------------------------------------------------


def test_report_is_identical_under_different_access_orders() -> None:
    archive, messages, _previous = story_corpus()
    source = "order-corpus"
    base = ac.compare_archive(archive, source=source)

    frames = list(ac.iter_archive_frames(archive, source))
    assert len(frames) == len(messages)

    import random

    for seed in range(6):
        shuffled = frames[:]
        random.Random(seed).shuffle(shuffled)
        reordered = ac.compare_frames(shuffled, source=source)
        assert reordered == base
        assert reordered.digest == base.digest

    reversed_frames = list(reversed(frames))
    assert ac.compare_frames(reversed_frames, source=source) == base

    # The message-iterable entry point uses content-derived stable locators.
    message_report = ac.compare_messages(messages, source="msg-corpus")
    for seed in range(4):
        shuffled_messages = messages[:]
        random.Random(100 + seed).shuffle(shuffled_messages)
        assert (
            ac.compare_messages(shuffled_messages, source="msg-corpus")
            == message_report
        )


def test_report_json_is_deterministic_and_serializable() -> None:
    archive, _messages, _ = story_corpus()
    report = ac.compare_archive(archive, source="json")
    encoded = report.canonical_json()
    assert len(json.loads(encoded)["groups"]) == len(report.groups)
    assert (
        json.loads(json.dumps(report.to_dict(), ensure_ascii=False))["digest"]
        == report.digest
    )
    assert len(report.digest) == 64
    # Re-encoding after a reordered run yields the same canonical JSON.
    import random

    frames = list(ac.iter_archive_frames(archive, "json"))
    random.Random(7).shuffle(frames)
    assert ac.compare_frames(frames, source="json").canonical_json() == encoded


def test_compressed_owner_names_are_decoded_and_attributed() -> None:
    frame = response_with_question("host.example.", b"\xc0\x0c")
    report = ac.compare_messages([frame], source="compressed")
    assert len(report.groups) == 1
    assert report.groups[0].canonical_name == "host.example."
    member = report.groups[0].members[0]
    assert member.source_range.answer_index == 0
    # The RR digest covers the on-wire compressed RR bytes.
    assert len(member.digest) == 64


# ---------------------------------------------------------------------------
# Archive helpers and CLI.
# ---------------------------------------------------------------------------


def test_build_and_iter_archive_roundtrip() -> None:
    frames = [
        message([rr(name_wire("a.example."))], message_id=1),
        message([rr(name_wire("b.example."))], message_id=2),
    ]
    archive = ac.build_archive(frames)
    assert archive[:2] == (len(frames[0]).to_bytes(2, "big"))
    recovered = list(ac.iter_archive_frames(archive, "rt"))
    assert [frame.wire for frame in recovered] == frames
    assert [frame.offset for frame in recovered] == [2, 2 + 2 + len(frames[0])]


def test_cli_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    archive, _messages, _ = story_corpus()
    path = tmp_path / "backup.archive"
    path.write_bytes(archive)
    exit_code = ac.main([str(path), "--json"])
    assert exit_code == 0
    output = json.loads(capsys.readouterr().out)
    assert output["source"] == str(path)
    assert output["group_count"] == 2
    assert len(output["failures"]) == 3

    text_exit = ac.main([str(path)])
    assert text_exit == 0
    text = capsys.readouterr().out
    assert "dup.example." in text
    assert "incomplete-name-tail" in text


def test_cli_fail_on_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "bad.archive"
    path.write_bytes(ac.build_archive([message([rr(b"\x03x")])]))
    assert ac.main([str(path), "--fail-on-errors"]) == 1
    capsys.readouterr()


# ---------------------------------------------------------------------------
# Performance / memory budget: 2000 tiny records under 4 s and 12 MiB.
# ---------------------------------------------------------------------------


def test_2000_tiny_records_meet_time_and_memory_budget() -> None:
    record_count = 2000
    base_names = [f"node-{index}.lab.example." for index in range(200)]
    frames: list[bytes] = []
    for index in range(record_count - 20):
        base = base_names[index % len(base_names)]
        if index % 3 == 0:
            owner = dns.name.from_text(base.upper()).to_wire()
        elif index % 3 == 1:
            owner = dns.name.from_text(base.replace(".lab.", ".LAB.")).to_wire()
        else:
            owner = name_wire(base)
        rdata = struct.pack("!I", index % 256) + b"\x00\x00\x00\x00"
        frames.append(message([rr(owner, rdata=rdata)], message_id=index))
    # Twenty corrupted tails spread through the corpus.
    for index in range(20):
        frames.append(
            struct.pack("!HHHHHH", 9000 + index, 0x8180, 0, 1, 0, 0)
            + b"\x03bad\x07tail\x07example"
        )
    archive = ac.build_archive(frames)

    gc.collect()
    tracemalloc.start()
    started = time.perf_counter()
    report = ac.compare_archive(archive, source="bench-2000")
    elapsed = time.perf_counter() - started
    _current, peak_traced = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert len(report.failures) == 20
    assert report.accepted_records == record_count - 20
    assert report.group_count == len(base_names)
    assert elapsed < 4.0, f"2000 records took {elapsed:.3f}s"
    # The tool's Python-level working set must stay far under 12 MiB extra.
    assert peak_traced < 12 * 2**20, f"tracemalloc peak {peak_traced} bytes"

    # A second pass in reverse frame order gives the same summary.
    reversed_report = ac.compare_frames(
        list(reversed(list(ac.iter_archive_frames(archive, "bench-2000")))),
        source="bench-2000",
    )
    assert reversed_report.digest == report.digest
