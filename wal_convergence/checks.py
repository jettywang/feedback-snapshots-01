"""Acceptance criteria turned into explicit, independently readable checks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .workload import WAL_LIMIT_BYTES


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "passed": self.passed, "detail": self.detail}


def _check(name: str, predicate: Callable[[], bool], detail: str) -> CheckResult:
    try:
        ok = bool(predicate())
    except Exception as exc:  # a broken predicate is a failure, not a crash
        ok = False
        detail = f"{detail} | evaluation error: {type(exc).__name__}: {exc}"
    return CheckResult(name, ok, detail)


def convergence_checks(result: dict[str, Any], checkpoint_records: list[dict[str, Any]]) -> list[CheckResult]:
    growth = result["growth"]
    held = result["truncate_while_held"]
    recovery = result["recovery"]
    passive = result["held"]["passive_on_writer_connections"]
    samples = [r for r in checkpoint_records if r.get("kind") == "wal_sample"]
    # Read-only samples show the on-disk WAL monotonically accumulating while
    # online PASSIVE checkpoints keep running, giving independently observed
    # growth rather than trusting the writers' self-report alone.
    observed_growth = (
        len(samples) >= 3
        and samples[-1]["wal_bytes"] > samples[0]["wal_bytes"]
        and max(s["wal_bytes"] for s in samples) >= WAL_LIMIT_BYTES
    )
    # Checkpoint progress is proven by the database page count growing while the
    # long reader is still pinned: PASSIVE copies committed frames into the db
    # file (page_count rises) even though the blocked restart/truncate keeps the
    # WAL file large. The reader's own snapshot still sees only its original 2
    # pages, so the copied pages are not visible to it.
    first_pages = samples[0]["db_page_count"] if samples else 0
    last_pages = samples[-1]["db_page_count"] if samples else 0
    frames_copied_into_db = last_pages > first_pages and passive["attempts"] >= 3
    wal_not_reclaimed = passive["wal_bytes_after"] >= WAL_LIMIT_BYTES
    wal_grew = growth["peak_wal_bytes"] >= growth["target_bytes"]

    return [
        _check(
            "long_reader_snapshot_never_changed",
            lambda: result["snapshot_unchanged_while_held"],
            f"frozen={result['frozen_snapshot']} fresh_after={result['fresh_reader']}",
        ),
        _check(
            "wal_grew_past_16MiB_while_blocked",
            lambda: wal_grew,
            f"peak={growth['peak_wal_bytes']} bytes target={growth['target_bytes']} bytes",
        ),
        _check(
            "read_only_sampling_observed_wal_growth",
            lambda: observed_growth,
            f"samples={len(samples)} bytes {samples[0]['wal_bytes'] if samples else 0}"
            f"->{samples[-1]['wal_bytes'] if samples else 0}",
        ),
        _check(
            "passive_checkpoint_copies_pages_but_cannot_reclaim_wal",
            lambda: frames_copied_into_db and wal_not_reclaimed,
            f"db_page_count {first_pages}->{last_pages} while WAL stayed "
            f"{passive['wal_bytes_after']} bytes (passive_attempts={passive['attempts']})",
        ),
        _check(
            "no_false_reclaim_while_reader_holds",
            lambda: held["wal_bytes_after"] >= WAL_LIMIT_BYTES
            and (held.get("raised_busy") or held.get("wal_log_frames", 0) > 0),
            f"after_truncate_attempt={held}",
        ),
        _check(
            "recovered_under_16MiB_within_2s",
            lambda: recovery["under_16miB"] and recovery["within_two_seconds"],
            f"wal_bytes={recovery['wal_bytes']} recovery_seconds={recovery['recovery_seconds']}",
        ),
        _check(
            "fresh_reader_advances_past_frozen",
            lambda: result["fresh_reader"]["count"] > result["frozen_snapshot"]["count"],
            f"frozen_count={result['frozen_snapshot']['count']} fresh_count={result['fresh_reader']['count']}",
        ),
    ]


def busy_checks(result: dict[str, Any]) -> list[CheckResult]:
    busy = result["busy"]
    retry = result["retry"]
    return [
        _check(
            "full_checkpoint_reported_busy",
            lambda: busy.get("status") == "busy",
            f"busy_record={busy}",
        ),
        _check(
            "busy_was_immediate_not_a_silent_wait",
            lambda: busy.get("status") == "busy" and busy.get("elapsed_ms", 9_999) < 50,
            f"elapsed_ms={busy.get('elapsed_ms')}",
        ),
        _check(
            "retry_after_release_succeeds",
            lambda: retry["frames"][0] >= 0 and result["holder_exitcode"] == 0,
            f"frames={retry['frames']} holder_exitcode={result['holder_exitcode']}",
        ),
    ]


def crash_checks(result: dict[str, Any]) -> list[CheckResult]:
    return [
        _check(
            "writer_process_hard_crashed",
            lambda: result["hard_exit_without_close"] and result["crasher_exitcode"] == 0,
            f"exitcode={result['crasher_exitcode']}",
        ),
        _check(
            "pre_crash_reader_kept_its_time_point",
            lambda: result["snapshot_during_unchanged"],
            f"before={result['snapshot_before']} after={result['snapshot_after']}",
        ),
        _check(
            "no_committed_write_lost",
            lambda: result["no_lost_write"],
            f"crash_writer={result['crash_writer']} counts "
            f"{result['snapshot_before']['count']}->{result['snapshot_after']['count']}",
        ),
        _check(
            "new_reader_sees_consistent_point",
            lambda: result["new_reader_snapshot"] == result["snapshot_after"],
            f"new={result['new_reader_snapshot']} recovered={result['snapshot_after']}",
        ),
        _check(
            "integrity_check_ok",
            lambda: result["integrity_check"] == "ok",
            f"integrity={result['integrity_check']}",
        ),
    ]


def latency_checks(result: dict[str, Any]) -> list[CheckResult]:
    return [
        _check(
            "p99_small_write_increase_at_most_25ms",
            lambda: result["within_budget"],
            f"median_delta={result['median_p99_delta_ms']}ms "
            f"max_delta={result['max_p99_delta_ms']}ms budget=25ms",
        ),
        _check(
            "contention_produced_real_lock_waits",
            lambda: any(
                r["contended"]["busy"]["busy_invocations"] > 0 for r in result["rounds"]
            ),
            "busy_invocations per round="
            + ",".join(str(r["contended"]["busy"]["busy_invocations"]) for r in result["rounds"]),
        ),
        _check(
            "wal_stays_bounded_in_normal_operation",
            lambda: result["final_wal_bytes"] <= WAL_LIMIT_BYTES,
            f"final_wal_bytes={result['final_wal_bytes']}",
        ),
    ]


CHECK_DISPATCH: dict[str, Callable[[dict[str, Any]], list[CheckResult]]] = {
    "busy_checkpoint": busy_checks,
    "crash_recovery": crash_checks,
    "latency": latency_checks,
}
