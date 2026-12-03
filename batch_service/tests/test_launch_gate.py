"""Behavior tests for the generation-bound gated startup chain.

These are plain synchronous pytest tests; each scenario is executed on both
asyncio and Trio via ``anyio.run`` so the suite does not depend on the AnyIO
pytest backend fixture or on the repository's addopts.
"""

from __future__ import annotations

import anyio
import pytest

from batch_service.acceptance import (
    Environment,
    case_cancel_after_confirm,
    case_cancel_before_confirm,
    case_permission_failure_restart,
    case_plain_start_soon,
    claim_barrier,
    confirm_barrier,
    run_matrix,
)
from batch_service.launch import LaunchOptions, PermissionConfig, StaleGenerationError

BACKENDS = ("asyncio", "trio")


def test_full_acceptance_matrix_passes_on_both_backends() -> None:
    report = run_matrix()
    assert report.ok, [
        (
            backend.backend,
            case.name,
            [check.name for check in case.failed_checks],
            case.error,
        )
        for backend in report.backends
        for case in backend.cases
        if not case.ok
    ]


@pytest.mark.parametrize("backend", BACKENDS)
def test_cancel_before_confirm_then_restart(backend: str) -> None:
    report = anyio.run(
        lambda: case_cancel_before_confirm(Environment.create()), backend=backend
    )
    assert report.error is None, report.error
    assert report.ok, [(check.name, check.detail) for check in report.failed_checks]


@pytest.mark.parametrize("backend", BACKENDS)
def test_cancel_after_confirm_before_claim_then_restart(backend: str) -> None:
    report = anyio.run(
        lambda: case_cancel_after_confirm(Environment.create()), backend=backend
    )
    assert report.error is None, report.error
    assert report.ok, [(check.name, check.detail) for check in report.failed_checks]


@pytest.mark.parametrize("backend", BACKENDS)
def test_permission_failure_then_immediate_restart(backend: str) -> None:
    report = anyio.run(
        lambda: case_permission_failure_restart(Environment.create()), backend=backend
    )
    assert report.error is None, report.error
    assert report.ok, [(check.name, check.detail) for check in report.failed_checks]


@pytest.mark.parametrize("backend", BACKENDS)
def test_plain_start_soon_path_still_works(backend: str) -> None:
    report = anyio.run(
        lambda: case_plain_start_soon(Environment.create()), backend=backend
    )
    assert report.error is None, report.error
    assert report.ok, [(check.name, check.detail) for check in report.failed_checks]


async def _stress_cancel_race(cancel_point: str) -> None:
    """Cancel repeatedly at each handshake-adjacent point and restart.

    Every acquired resource must be closed exactly once and every cancelled
    generation must report the cancelled outcome; the immediate restart always
    completes its consumption.
    """
    env = Environment.create()
    options = LaunchOptions(
        consume_items=1,
        confirm_barrier=confirm_barrier,
        claim_barrier=claim_barrier,
    )

    async with anyio.create_task_group() as driver_tg:
        for iteration in range(6):
            case = f"race-{cancel_point}-{iteration}"
            handle = env.launcher.new_handle(case)
            driver_tg.start_soon(
                env.launcher.run_generation, handle, PermissionConfig(), options
            )

            await handle.signals.config_waiting.wait()
            handle.signals.config_release.set()
            await handle.signals.resource_ready.wait()

            if cancel_point == "resource_ready":
                handle.cancel()
            elif cancel_point == "confirm_waiting":
                await handle.signals.confirm_waiting.wait()
                handle.cancel()
            elif cancel_point == "confirmed":
                await handle.signals.confirm_waiting.wait()
                handle.signals.confirm_release.set()
                await handle.signals.confirmed.wait()
                handle.cancel()
            elif cancel_point == "consumer_waiting":
                await handle.signals.confirm_waiting.wait()
                handle.signals.confirm_release.set()
                await handle.signals.confirmed.wait()
                await handle.signals.consumer_waiting.wait()
                handle.cancel()
            else:  # pragma: no cover - defensive against new parametrization
                raise AssertionError(f"unknown cancel point {cancel_point!r}")

            await handle.finished.wait()
            assert handle.outcome == "cancelled", (
                cancel_point,
                iteration,
                handle.outcome,
                handle.error,
            )

            restarted = env.launcher.new_handle(f"{case}-restart")
            driver_tg.start_soon(
                env.launcher.run_generation, restarted, PermissionConfig(), options
            )
            await restarted.signals.config_waiting.wait()
            restarted.signals.config_release.set()
            await restarted.signals.resource_ready.wait()
            restarted.signals.confirm_release.set()
            await restarted.signals.confirmed.wait()
            await restarted.signals.consumer_waiting.wait()
            restarted.signals.claim_release.set()
            await restarted.signals.available.wait()
            await restarted.finished.wait()
            assert restarted.outcome == "completed", restarted.error

    for resource in env.broker.resources.values():
        assert resource.close_count == 1, (
            resource.resource_id,
            resource.close_count,
            resource.closed_by,
        )


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "cancel_point",
    ["resource_ready", "confirm_waiting", "confirmed", "consumer_waiting"],
)
def test_aggressive_cancel_race_closes_every_resource_once(
    backend: str, cancel_point: str
) -> None:
    anyio.run(_stress_cancel_race, cancel_point, backend=backend)


async def _stale_result_rejected() -> None:
    env = Environment.create()
    options = LaunchOptions()

    async with anyio.create_task_group() as driver_tg:
        old = env.launcher.new_handle("stale-old")
        driver_tg.start_soon(
            env.launcher.run_generation, old, PermissionConfig(), options
        )
        await old.signals.config_waiting.wait()
        old.signals.config_release.set()
        await old.signals.resource_ready.wait()
        await old.signals.confirmed.wait()
        await old.signals.available.wait()
        await old.finished.wait()

        new = env.launcher.new_handle("stale-new")
        driver_tg.start_soon(
            env.launcher.run_generation, new, PermissionConfig(), options
        )
        await new.signals.config_waiting.wait()
        new.signals.config_release.set()
        await new.signals.resource_ready.wait()
        await new.signals.confirmed.wait()
        await new.signals.available.wait()

        with pytest.raises(StaleGenerationError):
            assert old.lease is not None
            env.registry.accept(old.generation, old.lease, actor="late")

        await new.finished.wait()

    assert env.journal.last("stale_result_rejected", case="stale-old") is not None


@pytest.mark.parametrize("backend", BACKENDS)
def test_stale_result_from_old_generation_is_rejected(backend: str) -> None:
    anyio.run(_stale_result_rejected, backend=backend)
