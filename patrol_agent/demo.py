"""End-to-end scenario reproducing the on-call failure mode.

Two upstreams serve the same agent process. The script:

1. starts a half-segmented report on the old connection and switches the
   on-duty connection before the final segment;
2. makes the other connection open a fresh report at the same time, proving
   no cross-splicing can happen;
3. closes the old connection and checks the unique unfinished report is
   discarded without corrupting new data;
4. pushes the same completed business identifier from both upstreams and
   checks it is delivered exactly once;
5. reports extra buffer usage and post-recovery visibility latency.
"""

import asyncio
import logging
import time

from websockets.asyncio.server import serve

from .agent import PatrolAgent
from .protocol import encode_report
from .upstream_server import ReportUpstream


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    old = ReportUpstream(fragment_size=32)
    new = ReportUpstream(fragment_size=32)

    async with (
        serve(old.handler, "127.0.0.1", 0) as old_server,
        serve(new.handler, "127.0.0.1", 0) as new_server,
    ):
        old_uri = f"ws://127.0.0.1:{old_server.sockets[0].getsockname()[1]}"
        new_uri = f"ws://127.0.0.1:{new_server.sockets[0].getsockname()[1]}"
        agent = PatrolAgent({"old": old_uri, "new": new_uri})
        await agent.start()
        try:
            await agent.wait_connected()

            half = encode_report("R-half", "x" * 100, 32)
            for frame in half[:-1]:
                await list(old.clients)[0].send(frame)
            fresh = encode_report("R-fresh", "y" * 100, 32)
            for frame in fresh:
                await list(new.clients)[0].send(frame)

            agent.select_upstream("new")
            report_id, report = await agent.get_report(timeout=5)
            assert report_id == "R-fresh" and report == "y" * 100
            print("fresh report on new connection delivered intact")

            await old.drop_clients()
            await asyncio.sleep(0.2)
            assert agent.status()["old"].in_flight == ()
            print("old connection reset; unfinished R-half discarded cleanly")

            await asyncio.sleep(0.3)
            for upstream in (old, new):
                for frame in encode_report("R-dup", "z" * 64, 32):
                    await list(upstream.clients)[0].send(frame)

            report_id, report = await agent.get_report(timeout=5)
            assert report_id == "R-dup"
            try:
                await agent.get_report(timeout=0.5)
            except asyncio.TimeoutError:
                print("duplicate business identifier delivered exactly once")
            else:
                raise AssertionError("duplicate report was delivered twice")

            t0 = time.monotonic()
            for frame in encode_report("R-latency", "small", 32):
                await list(old.clients)[0].send(frame)
            report_id, _ = await agent.get_report(timeout=5)
            latency_ms = (time.monotonic() - t0) * 1000
            assert report_id == "R-latency" and latency_ms < 200, latency_ms
            print(f"post-recovery small report visible in {latency_ms:.1f} ms")

            print(f"extra buffer used: {agent.buffer_used} bytes (< 8 MiB)")
            assert agent.buffer_used < 8 * 1024 * 1024
        finally:
            await agent.stop()
        print("all scenario checks passed")


if __name__ == "__main__":
    asyncio.run(main())
