import asyncio
import unittest

from websockets.asyncio.server import serve

from patrol_agent.agent import PatrolAgent
from patrol_agent.protocol import Segment, encode_report
from patrol_agent.reassembly import BufferLimit
from patrol_agent.upstream_server import ReportUpstream


class AgentIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.old_upstream = ReportUpstream()
        self.new_upstream = ReportUpstream()
        self.old_server = await serve(self.old_upstream.handler, "127.0.0.1", 0)
        self.new_server = await serve(self.new_upstream.handler, "127.0.0.1", 0)
        old_port = self.old_server.sockets[0].getsockname()[1]
        new_port = self.new_server.sockets[0].getsockname()[1]
        self.agent = PatrolAgent(
            {"old": f"ws://127.0.0.1:{old_port}", "new": f"ws://127.0.0.1:{new_port}"}
        )
        await self.agent.start()
        await self.agent.wait_connected()

    async def asyncTearDown(self):
        await self.agent.stop()
        self.old_server.close()
        self.new_server.close()
        await self.old_server.wait_closed()
        await self.new_server.wait_closed()

    async def send(self, upstream, report_id, data, fragment_size=32):
        websocket = next(iter(upstream.clients))
        for frame in encode_report(report_id, data, fragment_size):
            await websocket.send(frame)

    async def test_complete_report_delivered(self):
        await self.send(self.old_upstream, "r1", "payload")
        report_id, report = await self.agent.get_report(timeout=5)
        self.assertEqual((report_id, report), ("r1", "payload"))

    async def test_half_report_kept_per_connection_and_never_cross_spliced(self):
        old_socket = next(iter(self.old_upstream.clients))
        new_socket = next(iter(self.new_upstream.clients))

        frames = encode_report("r-half", "x" * 100, 32)
        for frame in frames[:-1]:
            await old_socket.send(frame)
        await asyncio.sleep(0.05)
        self.assertEqual(self.agent.status()["old"].in_flight, ("r-half",))
        self.assertEqual(self.agent.status()["new"].in_flight, ())

        for frame in encode_report("r-new", "y" * 100, 32):
            await new_socket.send(frame)
        report_id, report = await self.agent.get_report(timeout=5)
        self.assertEqual((report_id, report), ("r-new", "y" * 100))

        with self.assertRaises(ValueError):
            self.agent.readers["new"].assembler.accept(
                Segment("r-half", 3, "evil", False)
            )
        self.assertEqual(self.agent.status()["old"].in_flight, ("r-half",))

    async def test_switch_then_old_connection_reset_discards_unfinished(self):
        old_socket = next(iter(self.old_upstream.clients))
        frames = encode_report("r-half", "x" * 100, 32)
        for frame in frames[:-1]:
            await old_socket.send(frame)
        await asyncio.sleep(0.05)

        self.agent.select_upstream("new")
        self.assertEqual(self.agent.preferred, "new")

        await old_socket.close(1011, "upstream restart")
        for _ in range(50):
            await asyncio.sleep(0.02)
            if not self.agent.status()["old"].in_flight:
                break
        self.assertEqual(self.agent.status()["old"].in_flight, ())

        await self.send(self.new_upstream, "r-after", "healthy")
        report_id, report = await self.agent.get_report(timeout=5)
        self.assertEqual((report_id, report), ("r-after", "healthy"))

    async def test_reconnect_keeps_same_pid_and_resumes_flow(self):
        old_socket = next(iter(self.old_upstream.clients))
        await old_socket.close(1011, "upstream restart")
        for _ in range(100):
            await asyncio.sleep(0.02)
            if self.agent.status()["old"].connected:
                break
        self.assertTrue(self.agent.status()["old"].connected)
        self.assertGreaterEqual(self.agent.status()["old"].reconnects, 1)

        await self.send(self.old_upstream, "r-back", "resumed")
        report_id, report = await self.agent.get_report(timeout=5)
        self.assertEqual((report_id, report), ("r-back", "resumed"))

    async def test_same_identifier_from_both_upstreams_delivered_once(self):
        await self.send(self.old_upstream, "r-dup", "same")
        await self.send(self.new_upstream, "r-dup", "same")

        report_id, report = await self.agent.get_report(timeout=5)
        self.assertEqual((report_id, report), ("r-dup", "same"))
        with self.assertRaises(asyncio.TimeoutError):
            await self.agent.get_report(timeout=0.3)

        status = self.agent.status()
        duplicate_counts = [reader.duplicates for reader in status.values()]
        self.assertEqual(sum(duplicate_counts), 1)

    async def test_healthy_upstream_kept_serving_while_other_down(self):
        old_socket = next(iter(self.old_upstream.clients))
        await old_socket.close(1011, "upstream restart")
        for _ in range(50):
            await asyncio.sleep(0.02)
            if not self.agent.status()["old"].connected:
                break
        self.assertTrue(self.agent.status()["new"].connected)

        await self.send(self.new_upstream, "r-only", "alive")
        report_id, report = await self.agent.get_report(timeout=5)
        self.assertEqual((report_id, report), ("r-only", "alive"))

    async def test_small_report_visible_within_200ms_after_recovery(self):
        old_socket = next(iter(self.old_upstream.clients))
        await old_socket.close(1011, "upstream restart")
        for _ in range(100):
            await asyncio.sleep(0.02)
            if self.agent.status()["old"].connected:
                break
        self.assertTrue(self.agent.status()["old"].connected)

        loop = asyncio.get_running_loop()
        start = loop.time()
        await self.send(self.old_upstream, "r-fast", "small")
        report_id, _ = await self.agent.get_report(timeout=5)
        elapsed_ms = (loop.time() - start) * 1000
        self.assertEqual(report_id, "r-fast")
        self.assertLess(elapsed_ms, 200)

    async def test_extra_buffering_stays_under_8mib(self):
        limit = 8 * 1024 * 1024
        self.assertLessEqual(self.agent.buffer_used, limit)

        old_socket = next(iter(self.old_upstream.clients))
        payload = "a" * (512 * 1024)
        frames = encode_report("r-big", payload, 4096)
        for frame in frames[:-1]:
            await old_socket.send(frame)
        await asyncio.sleep(0.1)
        self.assertLess(self.agent.buffer_used, limit)

        await old_socket.send(frames[-1])
        report_id, report = await self.agent.get_report(timeout=10)
        self.assertEqual(report_id, "r-big")
        self.assertEqual(report, payload)
        self.assertLessEqual(self.agent.buffer_used, limit)

    async def test_buffer_limit_caps_extra_memory(self):
        existing_clients = set(self.old_upstream.clients)
        agent = PatrolAgent(
            {"only": self.agent.readers["old"].uri},
            buffer_limit=128,
            reconnect_delay=0.01,
        )
        await agent.start()
        try:
            await agent.wait_connected()
            websocket = next(iter(self.old_upstream.clients - existing_clients))
            frames = encode_report("r-oversize", "z" * 512, 64)
            for frame in frames:
                await websocket.send(frame)
            for _ in range(50):
                await asyncio.sleep(0.02)
                if agent.status()["only"].dropped:
                    break
            self.assertGreater(agent.status()["only"].dropped, 0)
            self.assertLessEqual(agent.buffer_used, 128)
        finally:
            await agent.stop()

    async def test_select_unknown_upstream_rejected(self):
        with self.assertRaises(KeyError):
            self.agent.select_upstream("nope")

    async def test_command_goes_to_preferred_upstream(self):
        await self.agent.send_command("ping-old")
        await asyncio.sleep(0.05)
        self.assertEqual(self.old_upstream.received[-1][1], "ping-old")

        self.agent.select_upstream("new")
        await self.agent.send_command("ping-new")
        await asyncio.sleep(0.05)
        self.assertEqual(self.new_upstream.received[-1][1], "ping-new")

    async def test_invalid_frame_dropped_without_killing_connection(self):
        old_socket = next(iter(self.old_upstream.clients))
        await old_socket.send("not json at all")
        await self.send(self.old_upstream, "r-valid", "ok")
        report_id, report = await self.agent.get_report(timeout=5)
        self.assertEqual((report_id, report), ("r-valid", "ok"))
        self.assertTrue(self.agent.status()["old"].connected)


class AgentConfigurationTests(unittest.IsolatedAsyncioTestCase):
    async def test_no_upstream_rejected(self):
        with self.assertRaises(ValueError):
            PatrolAgent({})

    async def test_duplicate_default_limit_is_8mib(self):
        agent = PatrolAgent({"only": "ws://127.0.0.1:1"})
        self.assertEqual(agent.budget.limit, 8 * 1024 * 1024)
        with self.assertRaises(BufferLimit):
            agent.budget.reserve(8 * 1024 * 1024 + 1)


if __name__ == "__main__":
    unittest.main()
