import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiormq.abc import DeliveredMessage
from pamqp.commands import Basic
from pamqp.header import ContentHeader

import aio_pika
from aio_pika.queue import Queue, QueueIterator
from aio_pika.robust_queue import RobustQueueIterator


class FakeMessage:
    """Minimal IncomingMessage stand-in recording terminal calls."""

    def __init__(self, name: str):
        self.name = name
        self.nack = AsyncMock()
        self.ack = AsyncMock()

    def __repr__(self) -> str:
        return f"<FakeMessage {self.name}>"


@pytest.fixture(params=[QueueIterator, RobustQueueIterator])
async def iterator(request):
    queue = MagicMock()
    queue.channel.is_closed = False
    queue.channel.closed.return_value = (
        asyncio.get_running_loop().create_future()
    )
    queue.channel._connection.closed.return_value = (
        asyncio.get_running_loop().create_future()
    )
    queue.cancel = AsyncMock()
    result = request.param(queue, prefetch_count=16)
    result._consumer_tag = "test-consumer"
    return result


async def test_buffered_messages_are_requeued_on_close(iterator):
    messages = [FakeMessage(f"buffered-{index}") for index in range(3)]
    for message in messages:
        await iterator.on_message(message)

    await iterator.close()

    for message in messages:
        message.nack.assert_awaited_once_with(
            requeue=True,
            multiple=False,
        )
    assert iterator._queue.empty()
    assert iterator._closed.done()


async def test_late_delivery_after_close_boundary_is_requeued(iterator):
    """A delivery whose dispatch reaches the iterator after the drain.

    aiormq runs every delivered consumer callback as an independent task and
    Basic.CancelOk does not wait for those tasks to reach the iterator.
    The close drain can therefore finish before an already parsed delivery
    lands in the iterator buffer. Such a message must be returned to the
    broker instead of being buried in the closed iterator.
    """
    buffered = FakeMessage("buffered")
    late = FakeMessage("late")
    await iterator.on_message(buffered)

    await iterator.close()

    # The already scheduled delivery task finally reaches on_message.
    await iterator.on_message(late)

    buffered.nack.assert_awaited_once_with(requeue=True, multiple=False)
    late.nack.assert_awaited_once_with(requeue=True, multiple=False)
    assert iterator._queue.empty()


async def test_message_handed_to_business_is_not_requeued_by_close(iterator):
    business = FakeMessage("business")
    await iterator.on_message(business)

    message = await iterator.__anext__()
    assert message is business

    await iterator.close()

    business.nack.assert_not_awaited()
    business.ack.assert_not_awaited()


async def test_repeated_close_is_safe_and_single_terminal_accounting(iterator):
    messages = [FakeMessage(f"again-{index}") for index in range(2)]
    for message in messages:
        await iterator.on_message(message)

    await iterator.close()
    await iterator.close()

    for message in messages:
        message.nack.assert_awaited_once_with(
            requeue=True,
            multiple=False,
        )
    assert iterator._queue.empty()


class _FakeUnderlay:
    """Fake aiormq channel recording nack frames."""

    def __init__(self):
        self.nacks = []
        self.consume_callback = None
        self.is_closed = False
        self.connection = SimpleNamespace(basic_nack=True)

    async def basic_consume(self, queue, consumer_callback, **kwargs):
        self.consume_callback = consumer_callback
        return SimpleNamespace(consumer_tag="ctag-fidelity")

    async def basic_cancel(self, consumer_tag, **kwargs):
        await asyncio.sleep(0)
        return SimpleNamespace()

    async def basic_nack(self, delivery_tag, multiple=False, requeue=True,
                         wait=True):
        self.nacks.append((delivery_tag, requeue))
        await asyncio.sleep(0)


class _FakeAioChannel:
    def __init__(self, underlay, loop):
        self._underlay = underlay
        self._closed = loop.create_future()
        self.is_closed = False
        self._connection = SimpleNamespace(
            closed=lambda: self._closed, is_closed=False, close_called=False)

    async def get_underlay_channel(self):
        return self._underlay

    def closed(self):
        return self._closed


def _delivered(tag, body, channel):
    return DeliveredMessage(
        delivery=Basic.Deliver(
            consumer_tag="ctag-fidelity", delivery_tag=tag,
            redelivered=False, exchange="", routing_key="q"),
        header=ContentHeader(), body=body, channel=channel,
    )


@pytest.mark.parametrize("iterator_cls", [QueueIterator, RobustQueueIterator])
async def test_real_consumer_chain_returns_late_delivery(iterator_cls):
    """Drive the real Queue.consume callback chain with real IncomingMessage."""
    loop = asyncio.get_running_loop()
    underlay = _FakeUnderlay()
    channel = _FakeAioChannel(underlay, loop)
    queue = Queue(
        channel=channel, name="q", durable=True, exclusive=False,
        auto_delete=False, arguments=None,
    )
    iterator = iterator_cls(queue)

    async with iterator:
        assert iterator.consumer_tag == "ctag-fidelity"

        for tag in (1, 2, 3):
            task = asyncio.create_task(
                underlay.consume_callback(_delivered(tag, f"m{tag}".encode(),
                                                      underlay)))
            await task

        await iterator.close()

        # aiormq would schedule this delivery task independently; it reaches
        # the iterator only after the close drain has completed.
        late = asyncio.create_task(
            underlay.consume_callback(_delivered(4, b"late", underlay)))
        await late
        await asyncio.sleep(0)

    assert sorted(tag for tag, _ in underlay.nacks) == [1, 2, 3, 4]
    assert all(requeue for _, requeue in underlay.nacks)
    assert iterator._queue.empty()
