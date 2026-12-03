from anyio import create_memory_object_stream, create_task_group, run
from anyio.streams.memory import MemoryObjectReceiveStream


async def consume(name: str, receive_stream: MemoryObjectReceiveStream[str]) -> None:
    async with receive_stream:
        async for item in receive_stream:
            print(f"{name} received {item!r}")


async def main() -> None:
    send_stream, receive_stream = create_memory_object_stream[str](2)
    standby = receive_stream.clone()
    async with create_task_group() as tg:
        tg.start_soon(consume, "worker", receive_stream)
        # The standby consumer is taken off duty: its pending receive() is woken up,
        # but items already buffered stay queued for the worker.
        standby.revoke()
        async with send_stream:
            await send_stream.send("approved item")


run(main)
