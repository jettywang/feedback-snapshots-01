"""Half-close drill for the stapled byte/object streams.

Scenario: a backend has sent its upload records and now waits for one acknowledgement
message from the peer. Ending the send half must not end the receive half. The drill
covers two places an end request can be cancelled at:

* *before the hand-off* -- the caller is cancelled before any ``send_eof()`` has
  reached the underlying stream;
* *after the hand-off* -- the underlying stream already applied EOF, but the caller
  is cancelled before ``send_eof()`` returns to it.

In both cases a second end request follows. The drill records how many EOF
indications the underlying send stream really applied, which queued acknowledgement
is still readable, and finishes with a full close. A third case checks that a
reported failure still lets the caller tell the send half was *not* accepted.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from anyio import (
    BrokenResourceError,
    CancelScope,
    ClosedResourceError,
    EndOfStream,
    Event,
    create_memory_object_stream,
    create_task_group,
    get_cancelled_exc_class,
    run,
)
from anyio.streams.stapled import StapledByteStream, StapledObjectStream

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from half_close_drill.streams import (  # noqa: E402
    MemoryByteReceiveStream,
    WatchfulByteSendStream,
    WatchfulObjectSendStream,
)


@dataclass
class Case:
    name: str
    pause_after_handoff: bool = False
    fail_handoff: bool = False


CASES = [
    Case("cancel-before-handoff"),
    Case("cancel-after-handoff", pause_after_handoff=True),
    Case("failed-end-request", fail_handoff=True),
]


def _jsonable(item: Any) -> Any:
    return item.decode() if isinstance(item, bytes) else item


async def _cancelled_call(
    call: Callable[[], Awaitable[None]], outcome: dict[str, Any]
) -> None:
    try:
        await call()
    except get_cancelled_exc_class():
        outcome["cancelled"] = True
        raise


async def _run_case(is_byte: bool, case: Case) -> dict[str, Any]:
    if is_byte:
        send_inner, _ = create_memory_object_stream[bytes](4)
        ack_send, ack_receive = create_memory_object_stream[bytes](4)
        send_stream: Any = WatchfulByteSendStream(
            send_inner,
            pause_after_handoff=case.pause_after_handoff,
            fail_handoff=case.fail_handoff,
        )
        receive_stream: Any = MemoryByteReceiveStream(ack_receive)
        stapled: Any = StapledByteStream(send_stream, receive_stream)
        record, ack = b"record", b"accept-1"
    else:
        send_inner, _ = create_memory_object_stream[str](4)
        ack_send, ack_receive = create_memory_object_stream[str](4)
        send_stream = WatchfulObjectSendStream(
            send_inner,
            pause_after_handoff=case.pause_after_handoff,
            fail_handoff=case.fail_handoff,
        )
        receive_stream = ack_receive
        stapled = StapledObjectStream(send_stream, receive_stream)
        record, ack = "record", "accept-1"

    # Upload records go out; the peer queues its acceptance and stops sending
    await stapled.send(record)
    await stapled.send(record)
    await ack_send.send(ack)
    await ack_send.aclose()

    row: dict[str, Any] = {"case": case.name, "stream": type(stapled).__name__}
    outcome: dict[str, Any] = {}

    if case.fail_handoff:
        try:
            await stapled.send_eof()
        except BrokenResourceError:
            row["first_outcome"] = "BrokenResourceError"
        else:
            row["first_outcome"] = "ok"
    else:
        if case.pause_after_handoff:
            # Cancelled *inside* send_eof(), after the underlying EOF was applied
            started = Event()

            async def first_and_cancel() -> None:
                started.set()
                async with create_task_group() as tg:
                    tg.start_soon(_cancelled_call, stapled.send_eof, outcome)
                    await send_stream.applied.wait()
                    tg.cancel_scope.cancel()
                    send_stream.release.set()

            await first_and_cancel()
            row["first_outcome"] = "cancelled" if outcome.get("cancelled") else "ok"
        else:
            # Cancelled *before* send_eof() is reached: a cancelled scope makes
            # the entry checkpoint raise, so nothing is handed to the stream
            with CancelScope() as scope:
                scope.cancel()
                await _cancelled_call(stapled.send_eof, outcome)

            row["first_outcome"] = "cancelled" if outcome.get("cancelled") else "ok"

    row["eof_after_first"] = send_stream.eof_count
    row["send_eof_delivered"] = stapled.send_eof_delivered

    if not case.fail_handoff:
        # Second, independent end request after the cancellation
        await stapled.send_eof()

    row["eof_after_second"] = send_stream.eof_count

    # The queued acknowledgement survives the half-close
    try:
        acks = [await stapled.receive()]
    except (EndOfStream, ClosedResourceError):
        acks = []

    try:
        await stapled.receive()
    except (EndOfStream, ClosedResourceError):
        row["receive_after_queue"] = "end-of-stream"
    else:
        row["receive_after_queue"] = "more-items"

    row["acks"] = [_jsonable(item) for item in acks]

    # Full close is independent of the half-close and closes both halves
    try:
        await stapled.aclose()
    except BrokenResourceError:
        row["aclose_outcome"] = "send-half reported failure"
    else:
        row["aclose_outcome"] = "closed"

    await send_inner.aclose()
    row["send_half_closed"] = send_stream.closed
    row["receive_half_closed"] = (
        receive_stream.closed
        if hasattr(receive_stream, "closed")
        else receive_stream._closed
    )
    return row


async def _collect() -> dict[str, list[dict[str, Any]]]:
    return {
        "byte": [await _run_case(True, case) for case in CASES],
        "object": [await _run_case(False, case) for case in CASES],
    }


def main() -> None:
    out = Path(__file__).resolve().parent / "results"
    out.mkdir(exist_ok=True)
    for backend in ("asyncio", "trio"):
        results = run(_collect, backend=backend)
        for kind, rows in results.items():
            (out / f"{backend}-{kind}.json").write_text(
                json.dumps(rows, indent=2) + "\n"
            )
            for row in rows:
                print(
                    f"{backend:>7} {kind:>6} {row['case']:<22} "
                    f"eofs={row['eof_after_first']}->{row['eof_after_second']} "
                    f"delivered={row['send_eof_delivered']} "
                    f"acks={row['acks']} "
                    f"send_closed={row['send_half_closed']} "
                    f"recv_closed={row['receive_half_closed']}"
                )


if __name__ == "__main__":
    main()
