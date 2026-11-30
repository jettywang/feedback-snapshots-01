import asyncio

from loguru import logger


def _record_sink():
    """Collect each emitted record keyed by its message."""

    def sink(message):
        sink.records[message.record["message"]] = dict(message.record["extra"])

    sink.records = {}
    return sink


def _contact_snapshot(approved):
    """Fields allowed for a contact record at a given approval state."""
    snapshot = {"request_id": "req-1"}
    if approved:
        snapshot["contact"] = "alice@example.com"
    return snapshot


def test_contact_removed_from_context_after_page_exit():
    sink = _record_sink()
    logger.add(sink, catch=False)

    async def page():
        with logger.contextualize(**_contact_snapshot(approved=True)):
            logger.info("inside-page")
        logger.info("after-exit")

    async def next_request():
        logger.info("next-request")

    async def main():
        await page()
        await next_request()

    asyncio.run(main())

    assert sink.records["inside-page"] == {
        "request_id": "req-1",
        "contact": "alice@example.com",
    }
    assert sink.records["after-exit"] == {}
    assert sink.records["next-request"] == {}
    assert "contact" not in sink.records["next-request"]


def test_spawned_tasks_keep_snapshot_but_late_task_is_clean():
    sink = _record_sink()
    logger.add(sink, catch=False)

    async def main():
        release = asyncio.Event()
        child_ready = asyncio.Event()

        async def child_started_before_exit():
            child_ready.set()
            await release.wait()
            logger.info("inside-child")

        async def child_started_after_exit():
            logger.info("late-child")

        with logger.contextualize(**_contact_snapshot(approved=True)):
            inside_child = asyncio.create_task(child_started_before_exit())
            await child_ready.wait()
            logger.info("parent-before-exit")

        logger.info("parent-after-exit")

        late_child = asyncio.create_task(child_started_after_exit())
        release.set()
        await asyncio.gather(inside_child, late_child)
        logger.info("parent-done")

    asyncio.run(main())

    allowed = {"request_id": "req-1", "contact": "alice@example.com"}
    assert sink.records["parent-before-exit"] == allowed
    assert sink.records["inside-child"] == allowed
    assert sink.records["parent-after-exit"] == {}
    assert sink.records["late-child"] == {}
    assert sink.records["parent-done"] == {}


def test_cancelled_child_logs_its_own_snapshot_and_context_is_reset():
    sink = _record_sink()
    logger.add(sink, catch=False)

    async def cancellable_child():
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            logger.info("child-cancel-cleanup")
            raise

    async def main():
        with logger.contextualize(**_contact_snapshot(approved=True)):
            child = asyncio.create_task(cancellable_child())
            await asyncio.sleep(0)
            child.cancel()
            try:
                await child
            except asyncio.CancelledError:
                pass
            logger.info("parent-still-inside")

        logger.info("parent-after-exit")

    asyncio.run(main())

    allowed = {"request_id": "req-1", "contact": "alice@example.com"}
    assert sink.records["child-cancel-cleanup"] == allowed
    assert sink.records["parent-still-inside"] == allowed
    assert sink.records["parent-after-exit"] == {}


def test_approval_snapshot_differs_before_and_after_consent():
    sink = _record_sink()
    logger.add(sink, catch=False)

    async def main():
        with logger.contextualize(**_contact_snapshot(approved=False)):
            logger.info("before-approval")
            with logger.contextualize(**_contact_snapshot(approved=True)):
                logger.info("after-approval")
            logger.info("approval-scope-exited")

        logger.info("page-exited")

    asyncio.run(main())

    assert sink.records["before-approval"] == {"request_id": "req-1"}
    assert sink.records["after-approval"] == {
        "request_id": "req-1",
        "contact": "alice@example.com",
    }
    assert sink.records["approval-scope-exited"] == {"request_id": "req-1"}
    assert sink.records["page-exited"] == {}


def test_delayed_async_sink_uses_snapshot_at_record_creation():
    seen = []

    async def slow_sink(message):
        await asyncio.sleep(0.05)
        seen.append((message.record["message"], dict(message.record["extra"])))

    async def main():
        logger.add(slow_sink, catch=False)

        with logger.contextualize(**_contact_snapshot(approved=False)):
            logger.info("pre-consent")
            with logger.contextualize(**_contact_snapshot(approved=True)):
                logger.info("post-consent")

        logger.info("after-exit")
        await logger.complete()

    asyncio.run(main())

    records = dict(seen)
    assert records["pre-consent"] == {"request_id": "req-1"}
    assert records["post-consent"] == {
        "request_id": "req-1",
        "contact": "alice@example.com",
    }
    assert records["after-exit"] == {}


def test_successive_pages_do_not_share_contact_information():
    sink = _record_sink()
    logger.add(sink, catch=False)

    async def page(request_id, contact):
        with logger.contextualize(request_id=request_id, contact=contact):
            logger.info(request_id)

    async def main():
        await page("req-1", "alice@example.com")
        await page("req-2", "bob@example.com")
        logger.info("between-pages")

    asyncio.run(main())

    assert sink.records["req-1"] == {
        "request_id": "req-1",
        "contact": "alice@example.com",
    }
    assert sink.records["req-2"] == {
        "request_id": "req-2",
        "contact": "bob@example.com",
    }
    assert sink.records["between-pages"] == {}
