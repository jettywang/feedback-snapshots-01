"""Inspection agent with two WebSocket upstreams in one process.

The agent keeps one reader task per upstream. Each reader owns its own
:class:`~patrol_agent.reassembly.ReportAssembler`, so a report started on one
connection can only ever be completed on that same connection. Completed
reports flow through one process-wide deduplicator and one delivery queue.

Switching the active (on-duty) connection never tears down the old one: a
report received half-way keeps its unique unfinished state and either drains
on the original connection or is dropped there after it closes. A new report
never references the old connection's assembler.
"""

import asyncio
import logging
import time
from contextlib import suppress
from dataclasses import dataclass

from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed

from .protocol import parse_segment
from .reassembly import BufferBudget, BufferLimit, ReportAssembler, ReportDeduplicator


logger = logging.getLogger("patrol_agent")

DEFAULT_BUFFER_LIMIT = 8 * 1024 * 1024
DEFAULT_RECONNECT_DELAY = 0.05
DEFAULT_MAX_RECONNECT_DELAY = 5.0
DEFAULT_OUTBOX_SIZE = 1024


@dataclass
class UpstreamStatus:
    """Observed health of one upstream connection."""

    name: str
    uri: str
    connected: bool
    reconnects: int
    in_flight: tuple[str, ...]
    received: int
    completed: int
    duplicates: int
    dropped: int
    last_error: str | None


class UpstreamReader:
    """One WebSocket connection with its private reassembly state."""

    def __init__(
        self,
        name: str,
        uri: str,
        budget: BufferBudget,
        outbox: asyncio.Queue[tuple[str, str]],
        deduplicator: ReportDeduplicator,
        reconnect_delay: float,
        max_reconnect_delay: float,
    ) -> None:
        self.name = name
        self.uri = uri
        self.budget = budget
        self.outbox = outbox
        self.deduplicator = deduplicator
        self.reconnect_delay = reconnect_delay
        self.max_reconnect_delay = max_reconnect_delay
        self.assembler = ReportAssembler(name, budget)
        self.connected = asyncio.Event()
        self.reconnects = 0
        self.received = 0
        self.completed = 0
        self.duplicates = 0
        self.dropped = 0
        self.last_error: str | None = None
        self.task: asyncio.Task[None] | None = None
        self.stop_event = asyncio.Event()
        self.websocket: ClientConnection | None = None

    async def run(self) -> None:
        delay = self.reconnect_delay
        while not self.stop_event.is_set():
            try:
                async with connect(self.uri) as websocket:
                    self.websocket = websocket
                    self.connected.set()
                    self.last_error = None
                    delay = self.reconnect_delay
                    logger.info("upstream %s connected to %s", self.name, self.uri)
                    async for message in websocket:
                        await self.handle_message(message)
            except ConnectionClosed as exc:
                self.last_error = str(exc)
            except (OSError, asyncio.TimeoutError) as exc:
                self.last_error = repr(exc)
            except Exception:
                logger.exception("upstream %s failed unexpectedly", self.name)
                raise
            finally:
                self.websocket = None
                self.connected.clear()
                self.assembler.reset()
            if self.stop_event.is_set():
                break
            self.reconnects += 1
            logger.info(
                "upstream %s reconnecting in %.3fs (%s)",
                self.name,
                delay,
                self.last_error,
            )
            with suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self.stop_event.wait(), timeout=delay)
            delay = min(delay * 2, self.max_reconnect_delay)

    async def handle_message(self, message: str | bytes) -> None:
        try:
            segment = parse_segment(message)
        except ValueError as exc:
            logger.warning("upstream %s discarded invalid frame: %s", self.name, exc)
            return
        self.received += 1
        try:
            report = self.assembler.accept(segment)
        except BufferLimit:
            logger.error(
                "upstream %s buffer budget exhausted; resetting connection",
                self.name,
            )
            self.dropped += len(self.assembler.in_flight)
            self.assembler.reset()
            if self.websocket is not None:
                await self.websocket.close(1011, "buffer budget exhausted")
            return
        except ValueError as exc:
            logger.warning("upstream %s discarded bad segment: %s", self.name, exc)
            self.assembler.drop(segment.report_id)
            self.dropped += 1
            return
        if report is None:
            return
        self.completed += 1
        if not self.deduplicator.remember(segment.report_id):
            self.duplicates += 1
            logger.info(
                "upstream %s duplicate report %s ignored", self.name, segment.report_id
            )
            return
        await self.outbox.put((segment.report_id, report))

    async def send(self, message: str | bytes) -> None:
        """Send on this connection, waiting for it to be connected."""
        while not self.stop_event.is_set():
            await self.connected.wait()
            if self.websocket is not None:
                await self.websocket.send(message)
                return
        raise ConnectionError(f"upstream {self.name} is stopped")

    async def stop(self) -> None:
        self.stop_event.set()
        if self.websocket is not None:
            with suppress(ConnectionClosed, OSError):
                await self.websocket.close()
        if self.task is not None:
            self.task.cancel()
            with suppress(asyncio.CancelledError):
                await self.task

    def status(self) -> UpstreamStatus:
        return UpstreamStatus(
            name=self.name,
            uri=self.uri,
            connected=self.connected.is_set(),
            reconnects=self.reconnects,
            in_flight=self.assembler.in_flight,
            received=self.received,
            completed=self.completed,
            duplicates=self.duplicates,
            dropped=self.dropped,
            last_error=self.last_error,
        )


class PatrolAgent:
    """One process consuming segmented reports from two upstreams."""

    def __init__(
        self,
        upstreams: dict[str, str],
        buffer_limit: int = DEFAULT_BUFFER_LIMIT,
        outbox_size: int = DEFAULT_OUTBOX_SIZE,
        reconnect_delay: float = DEFAULT_RECONNECT_DELAY,
        max_reconnect_delay: float = DEFAULT_MAX_RECONNECT_DELAY,
    ) -> None:
        if len(upstreams) < 1:
            raise ValueError("at least one upstream is required")
        self.budget = BufferBudget(buffer_limit)
        self.outbox: asyncio.Queue[tuple[str, str]] = asyncio.Queue(maxsize=outbox_size)
        self.deduplicator = ReportDeduplicator(self.budget)
        self.readers: dict[str, UpstreamReader] = {
            name: UpstreamReader(
                name=name,
                uri=uri,
                budget=self.budget,
                outbox=self.outbox,
                deduplicator=self.deduplicator,
                reconnect_delay=reconnect_delay,
                max_reconnect_delay=max_reconnect_delay,
            )
            for name, uri in upstreams.items()
        }
        self.preferred = next(iter(self.readers))
        self.started_at: float | None = None
        self.stopped = False

    async def start(self) -> None:
        self.started_at = time.monotonic()
        for reader in self.readers.values():
            reader.task = asyncio.create_task(reader.run())

    async def stop(self) -> None:
        if self.stopped:
            return
        self.stopped = True
        for reader in self.readers.values():
            await reader.stop()
        self.deduplicator.clear()

    async def get_report(self, timeout: float | None = None) -> tuple[str, str]:
        """Wait for the next unique completed report."""
        return await asyncio.wait_for(self.outbox.get(), timeout=timeout)

    def select_upstream(self, name: str) -> None:
        """Switch the on-duty connection used for sending commands."""
        if name not in self.readers:
            raise KeyError(f"unknown upstream {name!r}")
        logger.info("active upstream switched %s -> %s", self.preferred, name)
        self.preferred = name

    async def send_command(self, message: str | bytes) -> None:
        """Send a command on the currently on-duty upstream."""
        await self.readers[self.preferred].send(message)

    async def wait_connected(self, timeout: float = 5.0) -> None:
        """Wait until every upstream is connected."""
        await asyncio.wait_for(
            asyncio.gather(
                *(reader.connected.wait() for reader in self.readers.values())
            ),
            timeout=timeout,
        )

    def status(self) -> dict[str, UpstreamStatus]:
        return {name: reader.status() for name, reader in self.readers.items()}

    @property
    def buffer_used(self) -> int:
        return self.budget.used

    async def __aenter__(self) -> "PatrolAgent":
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: object,
    ) -> None:
        await self.stop()
