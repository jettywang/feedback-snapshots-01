"""Runnable acceptance drill for MemoryObjectReceiveStream.revoke().

Run one backend at a time:

    python memory_revoke_drill/drill.py asyncio
    python memory_revoke_drill/drill.py trio

The drill parks send() on a full buffer, interleaves withdrawing one receive clone
with resuming another clone's reads, and records which clone actually took each item,
the observed working order, and the queue statistics at every step. A plain two-clone
control path that never revokes anything runs last.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Literal

import anyio
from anyio import (
    BrokenResourceError,
    ClosedResourceError,
    EndOfStream,
    Event,
    create_memory_object_stream,
    create_task_group,
    wait_all_tasks_blocked,
)

Backend = Literal["asyncio", "trio"]


def stats(stream: Any) -> dict[str, Any]:
    statistics = stream.statistics()
    return {
        "buffer_used": statistics.current_buffer_used,
        "open_receive_streams": statistics.open_receive_streams,
        "tasks_waiting_send": statistics.tasks_waiting_send,
        "tasks_waiting_receive": statistics.tasks_waiting_receive,
    }


async def parked_send_and_revoke() -> dict[str, Any]:
    """Park a send on a full buffer, revoke a standby clone, then read."""
    send, primary = create_memory_object_stream[str](1)
    standby = primary.clone()
    events: list[dict[str, str]] = []
    record: dict[str, Any] = {"events": events}
    gate = Event()

    async def parked_sender(item: str) -> None:
        await gate.wait()
        try:
            await send.send(item)
            events.append({"actor": "sender", "outcome": "sent", "item": item})
        except BrokenResourceError:
            events.append({"actor": "sender", "outcome": "broken", "item": item})

    # Fill the buffer, then park a sending task behind it.
    send.send_nowait("buffered")
    gate.set()
    async with create_task_group() as tg:
        tg.start_soon(parked_sender, "queued")
        await wait_all_tasks_blocked()
        record["parked"] = stats(primary)
        assert record["parked"]["buffer_used"] == 1
        assert record["parked"]["tasks_waiting_send"] == 1

        # Withdraw the standby clone while the send is parked. This must not touch
        # the buffered item and must not release the parked sender yet.
        standby.revoke()
        await wait_all_tasks_blocked()
        record["after_revoke"] = stats(primary)
        assert record["after_revoke"]["buffer_used"] == 1
        assert record["after_revoke"]["open_receive_streams"] == 1
        assert record["after_revoke"]["tasks_waiting_send"] == 1

        # Resuming the eligible clone drains the buffer, freeing a slot for the parked
        # sender; the queued item then becomes the new buffered item.
        record["first_read"] = await primary.receive()
        events.append(
            {"actor": "primary", "outcome": "got", "item": record["first_read"]}
        )
        await wait_all_tasks_blocked()
        record["after_unblock"] = stats(primary)
        assert record["after_unblock"]["tasks_waiting_send"] == 0
        assert record["first_read"] == "buffered"

        record["second_read"] = await primary.receive()
        events.append(
            {"actor": "primary", "outcome": "got", "item": record["second_read"]}
        )
        record["after_drain"] = stats(primary)
        assert record["second_read"] == "queued"
        assert record["after_drain"]["buffer_used"] == 0

        send.close()
    standby.close()

    return record


async def waiting_clone_revoked() -> dict[str, Any]:
    """Revoke a clone that is already waiting, leaving a sibling eligible."""
    send, primary = create_memory_object_stream[str](0)
    standby = primary.clone()
    output: dict[str, Any] = {"events": []}

    async def standby_wait() -> None:
        try:
            await standby.receive()
            output["events"].append({"actor": "standby", "outcome": "got"})
        except ClosedResourceError:
            output["events"].append({"actor": "standby", "outcome": "closed"})
        except EndOfStream:
            output["events"].append({"actor": "standby", "outcome": "eof"})

    async def send_item() -> None:
        await send.send("item")

    async with create_task_group() as tg:
        tg.start_soon(standby_wait)
        await wait_all_tasks_blocked()
        output["waiting"] = stats(primary)
        assert output["waiting"]["tasks_waiting_receive"] == 1

        standby.revoke()
        await wait_all_tasks_blocked()
        output["after_revoke"] = stats(primary)
        assert output["after_revoke"]["open_receive_streams"] == 1
        assert output["after_revoke"]["tasks_waiting_receive"] == 0
        assert output["events"] == [{"actor": "standby", "outcome": "closed"}]

        # The remaining clone still receives the sent item.
        tg.start_soon(send_item)
        output["remaining_read"] = await primary.receive()
        assert output["remaining_read"] == "item"
        output["final"] = stats(primary)
        output["events"].append({"actor": "primary", "outcome": "got", "item": "item"})

    send.close()
    standby.close()
    return output


async def revoke_all_releases_sender() -> dict[str, Any]:
    """Withdrawing every eligible clone releases a parked send without losing data."""
    send, primary = create_memory_object_stream[str](1)
    standby = primary.clone()
    output: dict[str, Any] = {"events": []}

    async def parked_sender() -> None:
        try:
            await send.send("queued")
            output["events"].append({"actor": "sender", "outcome": "sent"})
        except BrokenResourceError:
            output["events"].append({"actor": "sender", "outcome": "broken"})

    send.send_nowait("buffered")
    async with create_task_group() as tg:
        tg.start_soon(parked_sender)
        await wait_all_tasks_blocked()
        output["parked"] = stats(primary)
        assert output["parked"]["tasks_waiting_send"] == 1

        primary.revoke()
        await wait_all_tasks_blocked()
        output["after_first_revoke"] = stats(primary)
        assert output["after_first_revoke"]["tasks_waiting_send"] == 1

        standby.revoke()
        await wait_all_tasks_blocked()
        output["after_last_revoke"] = stats(primary)
        assert output["after_last_revoke"]["open_receive_streams"] == 0
        assert output["after_last_revoke"]["buffer_used"] == 1

    send.close()
    return output


async def plain_clone_control() -> dict[str, Any]:
    """An ordinary cloned pair with no revoke still distributes items as before."""
    send, primary = create_memory_object_stream[str](2)
    clone = primary.clone()
    received: list[str] = []

    async def reader(name: str, stream: Any) -> None:
        while True:
            try:
                item = await stream.receive()
            except EndOfStream:
                break

            received.append(f"{name}:{item}")

    async with create_task_group() as tg:
        tg.start_soon(reader, "primary", primary)
        tg.start_soon(reader, "clone", clone)
        async with send:
            await send.send("first")
            await send.send("second")

    primary.close()
    clone.close()
    return {"received": received}


async def run_backend(backend: Backend) -> dict[str, Any]:
    return {
        "backend": backend,
        "parked_send_and_revoke": await parked_send_and_revoke(),
        "waiting_clone_revoked": await waiting_clone_revoked(),
        "revoke_all_releases_sender": await revoke_all_releases_sender(),
        "plain_clone_control": await plain_clone_control(),
    }


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ("asyncio", "trio"):
        raise SystemExit("usage: drill.py {asyncio|trio}")

    backend: Backend = sys.argv[1]  # type: ignore[assignment]
    result = anyio.run(run_backend, backend)
    print(json.dumps(result, indent=2, sort_keys=False))
    print("OK", file=sys.stderr)


if __name__ == "__main__":
    main()
