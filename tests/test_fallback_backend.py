from __future__ import annotations
import threading
import time

import pytest

import dramatiq
from dramatiq.message import Message
from dramatiq.results import FallbackBackend, ResultCancelled, ResultMissing, ResultSubscription, ResultTimeout, Results
from dramatiq.results.backends import StubBackend


class LocalStubBackend(StubBackend):
    """StubBackend with per-instance storage so two archives are independent."""

    def __init__(self, **kwargs):
        self.results = {}
        super().__init__(**kwargs)


def make_message(message_id, actor_name="do_work"):
    return Message(
        queue_name="default",
        actor_name=actor_name,
        args=(),
        kwargs={},
        options={},
        message_id=message_id,
    )


@pytest.fixture()
def archives():
    new_archive = LocalStubBackend(namespace="ns", use_namespace_prefix_keys=True)
    old_archive = LocalStubBackend(namespace="ns", use_namespace_prefix_keys=False)
    return new_archive, old_archive


@pytest.fixture()
def fallback(archives):
    new_archive, old_archive = archives
    return FallbackBackend([new_archive, old_archive])


def test_requires_at_least_one_backend():
    with pytest.raises(ValueError):
        FallbackBackend([])


def test_writes_only_reach_the_primary_backend(fallback, archives):
    new_archive, old_archive = archives
    message = make_message("write-1")

    fallback.store_result(message, 42, 60000)

    assert new_archive.build_message_key(message) in new_archive.results
    assert old_archive.build_message_key(message) not in old_archive.results


def test_stored_exceptions_only_reach_the_primary_backend(fallback, archives):
    new_archive, old_archive = archives
    message = make_message("write-ex-1")

    fallback.store_exception(message, RuntimeError("boom"), 60000)

    assert new_archive.build_message_key(message) in new_archive.results
    assert old_archive.build_message_key(message) not in old_archive.results


def test_reads_resolve_from_each_archive(fallback, archives):
    new_archive, old_archive = archives
    new_message = make_message("new-1")
    old_message = make_message("old-1")

    new_archive.store_result(new_message, "new", 60000)
    old_archive.store_result(old_message, "old", 60000)

    assert fallback.get_result(new_message) == "new"
    assert fallback.get_result(old_message) == "old"


def test_result_missing_when_no_archive_holds_it(fallback):
    with pytest.raises(ResultMissing):
        fallback.get_result(make_message("gone-1"))


def test_terminal_notification_in_both_archives_returns_one_value(fallback, archives):
    new_archive, old_archive = archives
    message = make_message("dup-1")
    new_archive.store_result(message, "terminal", 60000)
    old_archive.store_result(message, "terminal", 60000)

    values = {fallback.get_result(message) for _ in range(5)}
    assert values == {"terminal"}


def test_failure_stored_in_old_archive_unwraps(fallback, archives):
    _, old_archive = archives
    message = make_message("fail-1")
    old_archive.store_exception(message, ValueError("nope"), 60000)

    with pytest.raises(Exception) as exc_info:
        fallback.get_result(message)
    assert exc_info.value.orig_exc_type == "ValueError"


def test_blocking_wait_resolves_from_old_archive(fallback, archives):
    _, old_archive = archives
    message = make_message("wait-1")

    def fill():
        time.sleep(0.1)
        old_archive.store_result(message, "arrived", 60000)

    threading.Thread(target=fill).start()
    assert fallback.get_result(message, block=True, timeout=5000) == "arrived"


def test_blocking_wait_times_out(fallback):
    with pytest.raises(ResultTimeout):
        fallback.get_result(make_message("never-1"), block=True, timeout=150)


def test_subscription_returns_handle(fallback):
    message = make_message("sub-1")
    subscription = fallback.subscribe(message)
    assert isinstance(subscription, ResultSubscription)
    assert not subscription.cancelled


def test_subscribing_again_switches_and_withdraws_previous_handle(fallback):
    message = make_message("switch-1")
    first = fallback.subscribe(message)
    second = fallback.subscribe(message)

    assert first.cancelled
    assert not second.cancelled


def test_unsubscribe_withdraws_only_the_target_subscription(fallback):
    target = make_message("target-1")
    other = make_message("other-1")
    target_sub = fallback.subscribe(target)
    other_sub = fallback.subscribe(other)

    fallback.unsubscribe(target)

    assert target_sub.cancelled
    assert not other_sub.cancelled
    assert fallback._identity(target) not in fallback._subscriptions
    assert fallback._identity(other) in fallback._subscriptions


def test_cancelled_wait_raises_and_exits_promptly(fallback):
    message = make_message("cancel-1")
    subscription = fallback.subscribe(message)

    def cancel():
        time.sleep(0.1)
        subscription.cancel()

    threading.Thread(target=cancel).start()
    start = time.monotonic()
    with pytest.raises(ResultCancelled):
        subscription.wait(block=True, timeout=10000)
    assert time.monotonic() - start < 2.0
    assert fallback._identity(message) not in fallback._subscriptions


def test_cancel_event_directly_cancels_blocking_get(fallback):
    event = threading.Event()
    threading.Timer(0.1, event.set).start()
    with pytest.raises(ResultCancelled):
        fallback.get_result(make_message("event-1"), block=True, timeout=10000, cancel_event=event)


def test_late_callback_for_other_id_does_not_change_wait(fallback, archives):
    new_archive, _ = archives
    awaited = make_message("awaited-1")
    other = make_message("other-2")

    def deliver_other():
        time.sleep(0.1)
        new_archive.store_result(other, "other", 60000)

    threading.Thread(target=deliver_other).start()
    with pytest.raises(ResultTimeout):
        fallback.get_result(awaited, block=True, timeout=300)
    assert fallback.get_result(other) == "other"


def test_works_with_results_middleware_and_message_get_result(stub_broker, stub_worker, fallback):
    stub_broker.add_middleware(Results(backend=fallback))

    @dramatiq.actor(store_results=True)
    def do_work():
        return 7

    message = do_work.send()
    assert message.get_result(backend=fallback, block=True) == 7
