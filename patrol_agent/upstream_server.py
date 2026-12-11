"""Test/demo upstream serving segmented inspection reports.

Run one or two instances of this server to reproduce the two-upstream
topology. Each connected client receives every report pushed to the server;
reports are split into segments to exercise the agent's reassembly logic.
"""

import argparse
import asyncio
import logging

from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from .protocol import encode_report


logger = logging.getLogger("patrol_agent.upstream")


class ReportUpstream:
    """WebSocket server that fans segmented reports out to every client."""

    def __init__(self, fragment_size: int = 64, delay: float = 0.0) -> None:
        self.fragment_size = fragment_size
        self.delay = delay
        self.clients: set[ServerConnection] = set()
        self.received: list[tuple[ServerConnection, str | bytes]] = []

    async def handler(self, websocket: ServerConnection) -> None:
        self.clients.add(websocket)
        logger.info("client connected (%d online)", len(self.clients))
        try:
            async for message in websocket:
                self.received.append((websocket, message))
        except ConnectionClosed:
            pass
        finally:
            self.clients.discard(websocket)
            logger.info("client disconnected (%d online)", len(self.clients))

    async def push_report(self, report_id: str, data: str) -> None:
        frames = encode_report(report_id, data, self.fragment_size)
        websockets = list(self.clients)
        for websocket in websockets:
            for frame in frames:
                if self.delay:
                    await asyncio.sleep(self.delay)
                await websocket.send(frame)

    async def drop_clients(self) -> None:
        """Force every client to reconnect, like an unhealthy upstream."""
        for websocket in list(self.clients):
            await websocket.close(1011, "upstream restart")


async def serve_upstream(
    host: str, port: int, fragment_size: int, delay: float
) -> ReportUpstream:
    upstream = ReportUpstream(fragment_size=fragment_size, delay=delay)
    async with serve(upstream.handler, host, port) as server:
        logger.info("upstream listening on ws://%s:%d", host, port)
        await server.serve_forever()
    return upstream


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--fragment-size", type=int, default=64)
    parser.add_argument("--segment-delay", type=float, default=0.0)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    asyncio.run(
        serve_upstream(args.host, args.port, args.fragment_size, args.segment_delay)
    )


if __name__ == "__main__":
    main()
