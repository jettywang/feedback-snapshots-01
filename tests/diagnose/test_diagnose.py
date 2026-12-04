"""Tests for the read-only lock-ownership diagnostic entry point."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from filelock._identity import host_name, process_start_token
from filelock._soft import OwnerRecord, encode_marker
from filelock.diagnose import (
    VERDICT_CONFIRMED_LOCAL,
    VERDICT_FOREIGN,
    VERDICT_LOCAL_UNCONFIRMED,
    VERDICT_MISMATCH,
    VERDICT_OWNER_GONE,
    VERDICT_PROBE_INCONCLUSIVE,
    ProcessProbe,
    build_report,
    generations_match,
    inspect_path,
    main,
    render_text,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_DEAD_PID: int = 2**22 + 1
_NEEDS_START_TOKEN: pytest.MarkDecorator = pytest.mark.skipif(
    process_start_token(os.getpid()) is None, reason="this platform exposes no process start-time source"
)
_POSIX: pytest.MarkDecorator = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission/fifo semantics")


def _write_marker(path: Path, record: OwnerRecord) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encode_marker(record))
    return path


def _probe(
    *, alive: bool | None = True, start: int | None = 1000, error: str | None = None
) -> Callable[[int], ProcessProbe]:
    def probe(_pid: int) -> ProcessProbe:
        return ProcessProbe(
            alive=alive,
            alive_error=error if alive is None else None,
            start=start if alive is not False else None,
            start_error=None,
        )

    return probe


def _manifest(root: Path) -> dict[str, tuple[int, int, int, int, str]]:
    import hashlib

    manifest: dict[str, tuple[int, int, int, int, str]] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        st = path.stat()
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest[str(path.relative_to(root))] = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, digest)
    return manifest


def test_generations_match_uses_low64_rule() -> None:
    assert generations_match(123, 123)
    assert generations_match((0xABCD << 64) | 5, 5)
    assert generations_match(5, (0xABCD << 64) | 5)
    assert not generations_match(1, 2)
    assert not generations_match((0x1 << 64) | 1, (0x2 << 64) | 1)


def test_inspect_absent_path(tmp_path: Path) -> None:
    finding = inspect_path(tmp_path / "missing.lock")
    assert finding.verdict == "absent"
    assert finding.exists is False
    assert finding.review_required is False
    assert finding.reasons
    assert json.loads(json.dumps(finding.to_dict()))["verdict"] == "absent"


@_NEEDS_START_TOKEN
def test_confirmed_local_holder_with_real_identity(tmp_path: Path) -> None:
    marker = _write_marker(
        tmp_path / "share" / "live.lock",
        OwnerRecord(pid=os.getpid(), hostname=host_name(), mode="exclusive", start=process_start_token(os.getpid())),
    )
    before = _manifest(tmp_path)
    finding = inspect_path(marker)
    after = _manifest(tmp_path)

    assert finding.verdict == VERDICT_CONFIRMED_LOCAL
    assert finding.review_required is False
    assert finding.host_match is True
    assert finding.generation_match is True
    assert finding.probe_alive is True
    assert finding.record_kind == "filelock/2"
    assert before == after  # reading the report changed nothing on disk


def test_foreign_host_even_when_same_pid_is_alive_locally(tmp_path: Path) -> None:
    marker = _write_marker(
        tmp_path / "same-pid-foreign.lock",
        OwnerRecord(pid=os.getpid(), hostname="peer-baseline-node-07", mode="exclusive", start=999),
    )
    finding = inspect_path(marker, probe=_probe(alive=True, start=4242))

    assert finding.verdict == VERDICT_FOREIGN
    assert finding.review_required is False
    assert finding.host_match is False
    assert finding.pid == os.getpid()
    assert finding.probe_alive is True
    assert finding.current_start == 4242
    assert any("does not match this node identity" in reason for reason in finding.reasons)
    assert any("shared PID number is not evidence" in reason for reason in finding.reasons)


def test_local_marker_without_start_token_is_unconfirmed(tmp_path: Path) -> None:
    marker = _write_marker(
        tmp_path / "no-generation.lock",
        OwnerRecord(pid=os.getpid(), hostname=host_name(), mode="exclusive"),
    )
    finding = inspect_path(marker, probe=_probe(alive=True, start=555))

    assert finding.verdict == VERDICT_LOCAL_UNCONFIRMED
    assert finding.review_required is True
    assert finding.generation_match is None
    assert any("no process start token" in reason and "PID reuse" in reason for reason in finding.reasons)


def test_generation_mismatch_flags_recycled_pid(tmp_path: Path) -> None:
    marker = _write_marker(
        tmp_path / "recycled.lock",
        OwnerRecord(pid=os.getpid(), hostname=host_name(), mode="exclusive", start=1),
    )
    finding = inspect_path(marker, probe=_probe(alive=True, start=2))

    assert finding.verdict == VERDICT_MISMATCH
    assert finding.review_required is True
    assert finding.generation_match is False
    assert any("reallocated" in reason for reason in finding.reasons)


def test_dead_local_owner_is_stale_candidate_but_untouched(tmp_path: Path) -> None:
    marker = _write_marker(
        tmp_path / "gone.lock",
        OwnerRecord(pid=_DEAD_PID, hostname=host_name(), mode="exclusive", start=1_700_000_000_000_000),
    )
    raw_before = marker.read_bytes()
    finding = inspect_path(marker)

    assert finding.verdict == VERDICT_OWNER_GONE
    assert finding.review_required is True
    assert finding.probe_alive is False
    assert marker.read_bytes() == raw_before
    assert any("stale candidate" in reason and "leaves it untouched" in reason for reason in finding.reasons)


def test_controlled_probe_failure_is_inconclusive(tmp_path: Path) -> None:
    marker = _write_marker(
        tmp_path / "probe-down.lock",
        OwnerRecord(pid=os.getpid(), hostname=host_name(), mode="exclusive", start=1000),
    )
    finding = inspect_path(marker, probe=_probe(alive=None, error="OSError: simulated probe denial"))

    assert finding.verdict == VERDICT_PROBE_INCONCLUSIVE
    assert finding.review_required is True
    assert finding.probe_alive is None
    assert finding.probe_alive_error is not None
    assert "simulated probe denial" in finding.probe_alive_error
    assert any("inconclusive" in reason for reason in finding.reasons)


def test_live_pid_without_readable_start_is_inconclusive(tmp_path: Path) -> None:
    marker = _write_marker(
        tmp_path / "start-unreadable.lock",
        OwnerRecord(pid=os.getpid(), hostname=host_name(), mode="exclusive", start=1000),
    )
    finding = inspect_path(marker, probe=_probe(alive=True, start=None))

    assert finding.verdict == VERDICT_PROBE_INCONCLUSIVE
    assert finding.review_required is True
    assert any("cannot read its process start time" in reason for reason in finding.reasons)


@_POSIX
def test_permission_denied_marker_is_unreadable(tmp_path: Path) -> None:
    if os.geteuid() == 0:  # root bypasses DAC permissions
        pytest.skip("root ignores mode bits")
    marker = tmp_path / "denied.lock"
    marker.write_bytes(encode_marker(OwnerRecord(pid=1, hostname=host_name(), mode="exclusive")))
    marker.chmod(0o000)
    try:
        finding = inspect_path(marker)
    finally:
        marker.chmod(0o644)
    assert finding.verdict == "unreadable"
    assert finding.read_state == "unreadable"
    assert finding.read_error is not None
    assert "Permission denied" in finding.read_error


@_POSIX
def test_fifo_marker_is_reported_not_regular_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe.lock"
    os.mkfifo(fifo)
    finding = inspect_path(fifo)
    assert finding.verdict == "unreadable"
    assert finding.read_state == "not_regular"
    assert "fifo" in (finding.read_error or "").lower()


@pytest.mark.parametrize(
    ("content", "expected_kind", "expected_verdict"),
    [
        pytest.param("partial-write-no-newline", "none", "unrecognized_record", id="truncated"),
        pytest.param("not a lock record\nat all\n", "none", "unrecognized_record", id="garbage"),
    ],
)
def test_unrecognized_content(tmp_path: Path, content: str, expected_kind: str, expected_verdict: str) -> None:
    marker = tmp_path / "weird.lock"
    marker.write_text(content, encoding="utf-8")
    finding = inspect_path(marker)
    assert finding.record_kind == expected_kind
    assert finding.verdict == expected_verdict
    assert finding.review_required is True


def test_legacy_pid_host_marker_is_classified(tmp_path: Path) -> None:
    foreign_legacy = tmp_path / "legacy-foreign.lock"
    foreign_legacy.write_text(f"{os.getpid()}\nold-peer-host\n", encoding="ascii")
    finding = inspect_path(foreign_legacy, probe=_probe(alive=True))
    assert finding.record_kind == "legacy-pid-host"
    assert finding.verdict == VERDICT_FOREIGN
    assert finding.recorded_host == "old-peer-host"

    dead_legacy = tmp_path / "legacy-dead.lock"
    dead_legacy.write_text(f"{_DEAD_PID}\n{host_name()}\n{1700000000000000}\n", encoding="ascii")
    finding_dead = inspect_path(dead_legacy)
    assert finding_dead.record_kind == "legacy-pid-host"
    assert finding_dead.verdict == VERDICT_OWNER_GONE


def test_build_report_summary_text_and_json(tmp_path: Path) -> None:
    live_like = _write_marker(
        tmp_path / "a.lock",
        OwnerRecord(pid=os.getpid(), hostname="peer-node-07", mode="exclusive", start=1),
    )
    missing = tmp_path / "b.lock"
    report = build_report([live_like, missing], probe=_probe(alive=True, start=2))

    assert report.node == host_name()
    assert set(report.summary()) == {VERDICT_FOREIGN, "absent"}
    assert report.review_required_count == 0
    payload = json.loads(report.to_json())
    assert payload["report"] == "filelock-lock-ownership-baseline"
    assert len(payload["findings"]) == 2
    text = render_text(report)
    assert "read-only inspection" in text
    assert VERDICT_FOREIGN in text
    assert "No marker was created" in text


def test_cli_json_entry_point(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    marker = _write_marker(
        tmp_path / "cli.lock",
        OwnerRecord(pid=os.getpid(), hostname="peer-cli-node", mode="exclusive", start=7),
    )
    rc = main(["--json", str(marker)])
    captured = capsys.readouterr()
    assert rc == 0
    payload = json.loads(captured.out)
    assert payload["findings"][0]["verdict"] == VERDICT_FOREIGN


def test_cli_text_entry_point(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    marker = _write_marker(
        tmp_path / "cli-text.lock",
        OwnerRecord(pid=_DEAD_PID, hostname=host_name(), mode="exclusive", start=1),
    )
    rc = main([str(marker)])
    captured = capsys.readouterr()
    assert rc == 0
    assert VERDICT_OWNER_GONE in captured.out
    assert "REVIEW" in captured.out


def test_cli_directory_scan_non_recursive_and_recursive(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    share = tmp_path / "share"
    _write_marker(share / "top.lock", OwnerRecord(pid=1, hostname="peer", mode="exclusive"))
    (share / "notes.txt").write_text("notes\n", encoding="utf-8")
    nested = share / "nested"
    _write_marker(nested / "deep.lock", OwnerRecord(pid=2, hostname="peer2", mode="exclusive"))

    assert main(["--json", str(share)]) == 0
    top_payload = json.loads(capsys.readouterr().out)
    assert {Path(item["path"]).name for item in top_payload["findings"]} == {"top.lock", "notes.txt"}

    assert main(["--json", "--recursive", str(share)]) == 0
    deep_payload = json.loads(capsys.readouterr().out)
    assert {Path(item["path"]).name for item in deep_payload["findings"]} == {
        "top.lock",
        "notes.txt",
        "deep.lock",
    }
