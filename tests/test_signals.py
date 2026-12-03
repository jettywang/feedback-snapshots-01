from __future__ import annotations

import asyncio
import json
import os
import signal
import sys
from collections.abc import AsyncIterable

import pytest

import anyio
from anyio import create_task_group, fail_after, open_signal_receiver, to_thread

pytestmark = [
    pytest.mark.skipif(
        sys.platform == "win32",
        reason="Signal delivery cannot be tested on Windows",
    ),
    # Workaround for https://github.com/MagicStack/uvloop/issues/703
    pytest.mark.filterwarnings(
        "ignore:'asyncio.iscoroutinefunction' is deprecated:DeprecationWarning"
    ),
]


async def test_receive_signals() -> None:
    with open_signal_receiver(signal.SIGUSR1, signal.SIGUSR2) as sigiter:
        await to_thread.run_sync(os.kill, os.getpid(), signal.SIGUSR1)
        await to_thread.run_sync(os.kill, os.getpid(), signal.SIGUSR2)
        with fail_after(1):
            sigusr1 = await sigiter.__anext__()
            assert isinstance(sigusr1, signal.Signals)
            assert sigusr1 == signal.Signals.SIGUSR1

            sigusr2 = await sigiter.__anext__()
            assert isinstance(sigusr2, signal.Signals)
            assert sigusr2 == signal.Signals.SIGUSR2


async def test_task_group_cancellation_open() -> None:
    async def signal_handler() -> None:
        with open_signal_receiver(signal.SIGUSR1) as sigiter:
            async for _ in sigiter:
                pytest.fail("SIGUSR1 should not be sent")

            pytest.fail("signal_handler should have been cancelled")

        pytest.fail("open_signal_receiver should not suppress cancellation")

    async with create_task_group() as tg:
        tg.start_soon(signal_handler)
        tg.cancel_scope.cancel()


async def test_task_group_cancellation_consume() -> None:
    async def consume(sigiter: AsyncIterable[int]) -> None:
        async for _ in sigiter:
            pytest.fail("SIGUSR1 should not be sent")

        pytest.fail("consume should have been cancelled")

    with open_signal_receiver(signal.SIGUSR1) as sigiter:
        async with create_task_group() as tg:
            tg.start_soon(consume, sigiter)
            tg.cancel_scope.cancel()


def test_asyncio_host_handler_restored_after_receiver_exits() -> None:
    async def scenario() -> None:
        sig = signal.SIGUSR1
        loop = asyncio.get_running_loop()
        host_events: list[str] = []
        host_event = asyncio.Event()

        def host_maintenance() -> None:
            host_events.append("maintenance")
            host_event.set()

        # The scheduling host registered its maintenance handler the native way.
        loop.add_signal_handler(sig, host_maintenance)
        try:
            with open_signal_receiver(sig) as sigiter:
                await to_thread.run_sync(os.kill, os.getpid(), sig)
                with fail_after(2):
                    received = await sigiter.__anext__()

                assert received == sig

            # The host's original loop registration must be back in the registry.
            signal_registry = getattr(loop, "_signal_handlers", {})
            host_handle = signal_registry.get(sig)
            assert host_handle is not None
            assert host_handle._callback is host_maintenance
            assert host_handle._args == ()

            # The next maintenance request must reach the host, not the exited receiver.
            host_event.clear()
            await to_thread.run_sync(os.kill, os.getpid(), sig)
            with fail_after(2):
                await host_event.wait()

            assert host_events == ["maintenance"]
        finally:
            loop.remove_signal_handler(sig)

    anyio.run(scenario, backend="asyncio")


def test_asyncio_host_path_survives_early_exit_and_restart() -> None:
    async def scenario() -> None:
        sig = signal.SIGUSR1
        loop = asyncio.get_running_loop()
        host_events: list[int] = []
        host_event = asyncio.Event()

        def host_maintenance() -> None:
            host_events.append(1)
            host_event.set()

        loop.add_signal_handler(sig, host_maintenance)
        try:
            # First generation: the guard service enables the receiver, handles one
            # control event and retires early (its coroutine returns inside the scope).
            async def guard_service() -> None:
                with open_signal_receiver(sig) as sigiter:
                    await to_thread.run_sync(os.kill, os.getpid(), sig)
                    with fail_after(2):
                        received = await sigiter.__anext__()

                    assert received == sig

            await guard_service()

            signal_registry = getattr(loop, "_signal_handlers", {})
            assert signal_registry[sig]._callback is host_maintenance
            host_event.clear()
            await to_thread.run_sync(os.kill, os.getpid(), sig)
            with fail_after(2):
                await host_event.wait()

            assert len(host_events) == 1

            # Second generation: the receiver is started again and closed normally.
            with open_signal_receiver(sig) as sigiter:
                await to_thread.run_sync(os.kill, os.getpid(), sig)
                with fail_after(2):
                    received = await sigiter.__anext__()

                assert received == sig

            assert signal_registry[sig]._callback is host_maintenance
            host_event.clear()
            await to_thread.run_sync(os.kill, os.getpid(), sig)
            with fail_after(2):
                await host_event.wait()

            assert len(host_events) == 2
        finally:
            loop.remove_signal_handler(sig)

    anyio.run(scenario, backend="asyncio")


def test_signal_restore_audit_records_registration_and_delivery() -> None:
    # The audit runs isolated real-signal children plus an in-memory registration
    # double and saves the side-by-side record under verification/.
    from tests.signal_restore_audit import REPORT_JSON, run_audit

    report = run_audit()
    assert report["summary"]["ok"], json.dumps(report["summary"], ensure_ascii=False)
    assert REPORT_JSON.exists()

    scenario_names = {scenario["scenario"] for scenario in report["scenarios"]}
    assert {
        "normal_exit",
        "early_exit",
        "restart",
        "trio_host",
        "partial_failure",
        "backend_matrix_unsupported_double",
    } <= scenario_names

    matrix = {row["backend"]: row for row in report["backend_capability_matrix"]}
    assert matrix["asyncio (real event loop, POSIX)"]["supported"] is True
    assert matrix["trio (real, POSIX)"]["supported"] is True
    assert (
        matrix["minimal registration double (no restore contract)"]["supported"]
        is False
    )
