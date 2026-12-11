import asyncio

from asyncio.tasks import Task
from unittest.mock import Mock, call

import pytest

from sanic.app import Sanic
from sanic.application.state import ApplicationServerInfo, ServerStage
from sanic.response import empty


try:
    from unittest.mock import AsyncMock
except ImportError:
    from tests.asyncmock import AsyncMock  # type: ignore

pytestmark = pytest.mark.asyncio


async def dummy(n=0):
    for _ in range(n):
        await asyncio.sleep(1)
    return True


@pytest.fixture(autouse=True)
def mark_app_running(app: Sanic):
    app.state.server_info.append(
        ApplicationServerInfo(
            stage=ServerStage.SERVING, settings={}, server=AsyncMock()
        )
    )


async def test_add_task_returns_task(app: Sanic):
    task = app.add_task(dummy())

    assert isinstance(task, Task)
    assert len(app._task_registry) == 0


async def test_add_task_with_name(app: Sanic):
    task = app.add_task(dummy(), name="dummy")

    assert isinstance(task, Task)
    assert len(app._task_registry) == 1
    assert task is app.get_task("dummy")

    for task in app.tasks:
        assert task in app._task_registry.values()


async def test_cancel_task(app: Sanic):
    task = app.add_task(dummy(3), name="dummy")

    assert task
    assert not task.done()
    assert not task.cancelled()

    await asyncio.sleep(0.1)

    assert not task.done()
    assert not task.cancelled()

    await app.cancel_task("dummy")

    assert task.cancelled()


async def test_purge_tasks(app: Sanic):
    app.add_task(dummy(3), name="dummy")

    await app.cancel_task("dummy")

    assert len(app._task_registry) == 1

    app.purge_tasks()

    assert len(app._task_registry) == 0


async def test_purge_tasks_with_create_task(app: Sanic):
    app.add_task(asyncio.create_task(dummy(3)), name="dummy")

    await app.cancel_task("dummy")

    assert len(app._task_registry) == 1

    app.purge_tasks()

    assert len(app._task_registry) == 0


def test_shutdown_tasks_on_app_stop():
    class TestSanic(Sanic):
        shutdown_tasks = Mock()

    app = TestSanic("Test")

    @app.route("/")
    async def handler(_):
        return empty()

    app.test_client.get("/")

    app.shutdown_tasks.call_args == [
        call(timeout=0),
        call(15.0),
    ]


async def test_task_result_is_preserved(app: Sanic):
    async def return_value(x):
        await asyncio.sleep(0)
        return x

    task = app.add_task(return_value(42), name="return_42")

    result = await task

    assert result == 42
    assert task.result() == 42


async def test_task_result_with_callable(app: Sanic):
    async def coro_with_app(app):
        await asyncio.sleep(0)
        return app.name

    task = app.add_task(coro_with_app, name="return_app_name")

    result = await task

    assert result == app.name
    assert task.result() == app.name


async def test_delayed_task_runs_after_loop_start(app: Sanic):
    app.state.server_info.clear()
    started = asyncio.Event()
    finished = asyncio.Event()

    async def child():
        started.set()
        await asyncio.sleep(0.05)
        finished.set()

    app.add_task(child)

    assert app._delayed_tasks
    await app.dispatch_delayed_tasks(app)
    await asyncio.wait_for(started.wait(), 1)

    token = next(iter(app._task_registry))
    assert app.get_task(token) is not None

    await asyncio.wait_for(finished.wait(), 1)
    await asyncio.sleep(0)
    assert app._delayed_tasks == []
    assert token not in app._task_registry


async def test_delayed_task_withdrawn_before_start_is_cancelled(app: Sanic):
    app.state.server_info.clear()
    ran = False

    async def child():
        nonlocal ran
        ran = True

    app.add_task(child)
    token = next(iter(app._delayed_tasks))

    # Removing the pending entry is a withdrawal of the scheduling rule.
    app._delayed_tasks.remove(token)

    await app.dispatch_delayed_tasks(app)
    await asyncio.sleep(0)

    assert not ran
    assert app._delayed_tasks == []
    assert token not in app._task_registry


async def test_reused_task_name_does_not_inherit_old_result(app: Sanic):
    order = []

    async def slow():
        order.append("old:start")
        await asyncio.sleep(0.2)
        order.append("old:end")
        return "old"

    async def fast():
        order.append("new:start")
        await asyncio.sleep(0)
        order.append("new:end")
        return "new"

    first = app.add_task(slow(), name="cycle")
    await app.cancel_task("cycle")
    second = app.add_task(fast(), name="cycle")

    await asyncio.sleep(0.1)

    assert order == ["new:start", "new:end"]
    assert second.result() == "new"
    assert app.get_task("cycle") is second
    assert first.cancelled()


async def test_old_generation_cannot_cancel_new_task(app: Sanic):
    async def slow():
        await asyncio.sleep(0.1)

    async def fast():
        await asyncio.sleep(0.05)

    first = app.add_task(slow(), name="cycle")
    old_generation = app._task_generations["cycle"]
    second = app.add_task(fast(), name="cycle")

    await app.cancel_task(
        "cycle", generation=old_generation, raise_exception=False
    )

    # The superseded owner was terminated when the name was reused, and a
    # request scoped to its generation cannot reach the new owner.
    assert not second.cancelled()
    assert app.get_task("cycle") is second
    await asyncio.sleep(0)
    assert first.cancelled()
    await second

async def test_withdrawing_stale_token_does_not_cancel_new_task(app: Sanic):
    app.state.server_info.clear()

    async def slow():
        await asyncio.sleep(5)

    async def fast():
        await asyncio.sleep(0.02)

    app.add_task(slow)
    token = next(iter(app._delayed_tasks))
    await app.dispatch_delayed_tasks(app)
    await asyncio.sleep(0)

    # A new cycle adopts the same token; the old bookkeeping is now stale.
    stale_spec = app._delayed_task_specs[token]
    replacement = app._loop_add_task(
        fast(), app, asyncio.get_running_loop(), name=token
    )

    app._withdraw_delayed_task(token)

    assert not replacement.cancelled()
    await replacement
    assert app.get_task(token) is replacement
    assert stale_spec.generation < app._task_generations[token]

