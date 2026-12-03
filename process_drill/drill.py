"""Reproducible AnyIO subprocess integration drill (no network access).

Five scenarios are exercised on one backend per process:

  1. run_process(check=False) ........ whole-archive contract
  2. run_process(check=True) ......... nonzero exit -> CalledProcessError
  3. open_process, drained correctly . incremental vs whole-archive checkpoints
  4. open_process, exit-code-only
       anti-pattern .................. partial streams falsely archived as full
  5. open_process, cancel after half a
       warning then controlled cleanup

The three independent observation facts are logged separately wherever they
occur: process exit, stdout EOF and stderr EOF. Timestamps come from a single
monotonic clock so ordering within a run is meaningful.
"""
from __future__ import annotations

import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from anyio import (
    CancelScope,
    EndOfStream,
    create_task_group,
    get_cancelled_exc_class,
    open_process,
    run_process,
    sleep,
)
from subprocess import CalledProcessError, PIPE

HERE = Path(__file__).parent
CHILD = [sys.executable, str(HERE / "child.py")]
LONG_CHILD = [sys.executable, str(HERE / "child_long.py")]
READ_CHUNK = 2048  # half of the 4096-byte warning => deterministic partial read
WARNING_BODY = b"W" * 4095
FULL_WARNING = b"WARN " + WARNING_BODY + b"\n"
FULL_STDOUT = b"STATUS boot\nSTATUS done\n"
EXIT_STATUS = 3


def clock() -> float:
    return time.monotonic()


def log(events: list[dict[str, object]], name: str, **extra: object) -> None:
    events.append({"t": round(clock(), 6), "event": name, **extra})


async def drain(
    stream: object,
    label: str,
    events: list[dict[str, object]],
    stop_after_bytes: int | None = None,
) -> bytes:
    """Drain a receive stream, recording every chunk and the EOF fact."""
    buf = bytearray()
    while True:
        try:
            chunk = await stream.receive(READ_CHUNK)
        except EndOfStream:
            log(events, f"{label}_eof", bytes_so_far=len(buf))
            break

        buf.extend(chunk)
        log(events, f"{label}_chunk", chunk=len(chunk), bytes_so_far=len(buf))
        if stop_after_bytes is not None and len(buf) >= stop_after_bytes:
            log(events, f"{label}_stop_requested", bytes_so_far=len(buf))
            break

    return bytes(buf)


async def scenario_run_process_no_check(
    events: list[dict[str, object]],
) -> dict[str, object]:
    t0 = clock()
    result = await run_process(CHILD, stdout=PIPE, stderr=PIPE, check=False)
    log(events, "run_process_returned")
    return {
        "scenario": "run_process(check=False)",
        "returncode": result.returncode,
        "stdout_complete": result.stdout == FULL_STDOUT,
        "stderr_complete": result.stderr == FULL_WARNING,
        "stdout_bytes": len(result.stdout or b""),
        "stderr_bytes": len(result.stderr or b""),
        "whole_archive_confirmable": (
            result.returncode == EXIT_STATUS
            and result.stdout == FULL_STDOUT
            and result.stderr == FULL_WARNING
        ),
        "elapsed_ms": round((clock() - t0) * 1000, 3),
    }


async def scenario_run_process_checked(
    events: list[dict[str, object]],
) -> dict[str, object]:
    t0 = clock()
    captured: dict[str, object] = {}
    try:
        await run_process(CHILD, stdout=PIPE, stderr=PIPE, check=True)
        captured["raised"] = None
    except CalledProcessError as exc:
        captured["raised"] = "CalledProcessError"
        captured["returncode"] = exc.returncode
        captured["stdout_complete"] = exc.output == FULL_STDOUT
        captured["stderr_complete"] = exc.stderr == FULL_WARNING
        captured["stderr_bytes"] = len(exc.stderr or b"")

    log(events, "checked_path_resolved")
    captured.update(
        {
            "scenario": "run_process(check=True)",
            "elapsed_ms": round((clock() - t0) * 1000, 3),
        }
    )
    return captured


async def scenario_open_process_correct(
    events: list[dict[str, object]],
) -> dict[str, object]:
    t0 = clock()
    async with await open_process(CHILD, stdout=PIPE, stderr=PIPE) as process:
        streams: dict[str, bytes] = {}

        async def worker(label: str) -> None:
            streams[label] = await drain(
                process.stdout if label == "stdout" else process.stderr,
                label,
                events,
            )

        async with create_task_group() as tg:
            tg.start_soon(worker, "stdout")
            tg.start_soon(worker, "stderr")
            rc = await process.wait()
            log(
                events,
                "process_exit",
                returncode=rc,
                returncode_at_exit=process.returncode,
            )

        # Reached only after both receive streams raised EndOfStream.
        log(
            events,
            "both_streams_eof",
            stdout_eof_seen=any(e["event"] == "stdout_eof" for e in events),
            stderr_eof_seen=any(e["event"] == "stderr_eof" for e in events),
        )

    return {
        "scenario": "open_process, drained correctly",
        "returncode": rc,
        "stdout_complete": streams["stdout"] == FULL_STDOUT,
        "stderr_complete": streams["stderr"] == FULL_WARNING,
        "stdout_bytes": len(streams["stdout"]),
        "stderr_bytes": len(streams["stderr"]),
        "whole_archive_confirmable": (
            process.returncode == EXIT_STATUS
            and streams["stdout"] == FULL_STDOUT
            and streams["stderr"] == FULL_WARNING
        ),
        "elapsed_ms": round((clock() - t0) * 1000, 3),
    }


async def scenario_exit_code_only(events: list[dict[str, object]]) -> dict[str, object]:
    """Anti-pattern: trust the exit code and archive un-drained streams as full."""
    t0 = clock()
    async with await open_process(CHILD, stdout=PIPE, stderr=PIPE) as process:
        assert process.stderr is not None
        # The consumer has only pulled the first half of the warning.
        partial_stderr = await drain(
            process.stderr, "stderr", events, stop_after_bytes=READ_CHUNK
        )
        rc = await process.wait()
        log(events, "process_exit", returncode=rc)

        # The exit code is treated as proof that both streams are complete.
        # Nothing here established stdout EOF or stderr EOF.
        archived_stdout = b""
        archived_stderr = partial_stderr
        claimed_complete = True
        log(
            events,
            "archive_snapshot_on_exit_code_only",
            stdout_eof_seen=False,
            stderr_eof_seen=False,
        )

    return {
        "scenario": "open_process, exit-code-only anti-pattern",
        "returncode": rc,
        "archived_stdout_bytes": len(archived_stdout),
        "archived_stderr_bytes": len(archived_stderr),
        "claimed_complete": claimed_complete,
        "stdout_matches_full_record": archived_stdout == FULL_STDOUT,
        "stderr_matches_full_record": archived_stderr == FULL_WARNING,
        "unread_stderr_bytes_discarded": len(FULL_WARNING) - len(archived_stderr),
        "anti_pattern_detected": (
            claimed_complete
            and (archived_stderr != FULL_WARNING or archived_stdout != FULL_STDOUT)
        ),
        "elapsed_ms": round((clock() - t0) * 1000, 3),
    }


async def scenario_cancel_half_warning(
    events: list[dict[str, object]], cancelled_exc: type[BaseException]
) -> dict[str, object]:
    """Cancel after half the warning is in hand; child exits on its own."""
    t0 = clock()
    partial_stderr = bytearray()
    caught: list[str] = []

    async with await open_process(CHILD, stdout=PIPE, stderr=PIPE) as process:
        pid = process.pid

        async def read_half_then_cancel() -> None:
            assert process.stderr is not None
            data = await drain(
                process.stderr, "stderr", events, stop_after_bytes=READ_CHUNK
            )
            partial_stderr.extend(data)
            log(events, "half_warning_in_hand", stderr_bytes=len(partial_stderr))
            scope.cancel()
            # Cancellation must surface at the next checkpoint.
            await process.wait()

        with CancelScope() as scope:
            try:
                async with create_task_group() as tg:
                    tg.start_soon(read_half_then_cancel)
                    rc = await process.wait()
                    log(events, "process_exit_inside_scope", returncode=rc)
            except cancelled_exc:
                caught.append(cancelled_exc.__name__)
                log(events, "cancellation_caught")

        # The child reaches its natural nonzero exit; cleanup reaps without a kill.
        await process.aclose()
        natural_exit = process.returncode == EXIT_STATUS
        log(
            events,
            "controlled_cleanup_done",
            returncode=process.returncode,
            kill_path_taken=not natural_exit,
        )

    return {
        "scenario": "open_process, cancel after half warning + cleanup",
        "pid": pid,
        "caught_exception": caught[0] if caught else None,
        "returncode_after_cleanup": process.returncode,
        "stderr_bytes_recovered": len(partial_stderr),
        "half_warning_is_partial": bytes(partial_stderr) != FULL_WARNING,
        "missing_bytes_vs_full_warning": len(FULL_WARNING) - len(partial_stderr),
        "kill_path_taken": not natural_exit,
        "whole_archive_confirmable": False,
        "elapsed_ms": round((clock() - t0) * 1000, 3),
    }


async def scenario_forced_kill_cleanup(
    events: list[dict[str, object]], cancelled_exc: type[BaseException]
) -> dict[str, object]:
    """Cancel a child that ignores SIGTERM so controlled cleanup escalates to SIGKILL.

    The explicit terminate() -> wait() -> kill() -> wait() sequence is used on
    purpose: relying on Process.aclose() alone differs between backends. The
    asyncio backend closes pipes and waits for SIGPIPE rather than signalling,
    so a child that never writes again and ignores SIGTERM would hang there.
    """
    t0 = clock()
    caught: list[str] = []

    async with await open_process(LONG_CHILD, stdout=PIPE, stderr=PIPE) as process:
        pid = process.pid
        assert process.stdout is not None
        ready = await process.stdout.receive(64)
        log(events, "long_child_ready", line=ready.decode().strip())

        with CancelScope() as scope:
            scope.cancel()
            try:
                await process.wait()
            except cancelled_exc:
                caught.append(cancelled_exc.__name__)
                log(events, "cancellation_caught")

        returncode_before = process.returncode
        process.terminate()
        log(events, "terminate_sent", signal="SIGTERM")
        # The child ignores SIGTERM; give the kernel a chance to deliver it.
        await sleep(0.2)
        still_alive_after_term = process.returncode is None
        if still_alive_after_term:
            process.kill()
            log(events, "kill_sent", signal="SIGKILL")

        reaped = await process.wait()
        log(
            events,
            "controlled_cleanup_done",
            returncode_before=returncode_before,
            returncode=reaped,
            escalated_to_kill=still_alive_after_term,
        )
        await process.aclose()

    return {
        "scenario": "open_process, forced kill on SIGTERM-immune child",
        "pid": pid,
        "caught_exception": caught[0] if caught else None,
        "returncode_before_cleanup": returncode_before,
        "returncode_after_cleanup": reaped,
        "negative_signal_code": isinstance(reaped, int) and reaped < 0,
        "escalated_to_kill": still_alive_after_term,
        "whole_archive_confirmable": False,
        "elapsed_ms": round((clock() - t0) * 1000, 3),
    }


SCENARIOS = (
    scenario_run_process_no_check,
    scenario_run_process_checked,
    scenario_open_process_correct,
    scenario_exit_code_only,
    scenario_cancel_half_warning,
    scenario_forced_kill_cleanup,
)
CANCEL_SCENARIOS = {scenario_cancel_half_warning, scenario_forced_kill_cleanup}


async def amain(backend: str) -> dict[str, object]:
    cancelled_exc = get_cancelled_exc_class()
    report: dict[str, object] = {"backend": backend, "child": CHILD, "scenarios": []}
    for index, scenario in enumerate(SCENARIOS, start=1):
        events: list[dict[str, object]] = []
        log(events, "scenario_start", index=index)
        try:
            if scenario in CANCEL_SCENARIOS:
                summary = await scenario(events, cancelled_exc)
            else:
                summary = await scenario(events)

            summary["status"] = "ok"
        except cancelled_exc:
            summary = {"scenario": scenario.__name__, "status": "cancelled-escaped"}
        except Exception as exc:  # noqa: BLE001 - record real backend behavior
            summary = {
                "scenario": scenario.__name__,
                "status": "error",
                "error_type": type(exc).__name__,
                "error": str(exc),
            }

        summary["events"] = events
        report["scenarios"].append(summary)  # type: ignore[attr-defined]

    return report


def main(argv: Sequence[str]) -> int:
    backend = argv[1] if len(argv) > 1 else "asyncio"
    report = __import__("anyio").run(amain, backend, backend=backend)
    out_path = HERE / "results" / f"{backend}.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
