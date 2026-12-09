.. _cutover:

Redis Cutover Without Dropped Results
=====================================

Migrating a live Huey deployment from one Redis instance to another normally
creates a short window in which the two stores hold different slices of state.
A task result can be *taken* from the old side while the worker that just
enqueued the next pipeline stage is already reading the new side, where the
first stage's terminal value is not visible yet. The second stage then starts
without a confirmed value from its parent.

The :mod:`huey.contrib.cutover` module removes that window by combining the two
backends behind one storage facade and by gating every pipeline stage on a
confirmed terminal value from its parent.

The storage facade
------------------

:class:`~huey.contrib.cutover.DualStorage` wraps two regular storages (for
example two :class:`~huey.storage.RedisStorage` instances) and drives them
through an explicit state machine::

    active  ->  dual_write  ->  cutover  ->  drained

* ``active``: the old side is authoritative and the only side written.
* ``dual_write``: every queue, schedule and result write goes to both sides;
  reads fall back to the other side and back-fill it, and result reads are
  non-destructive so a value viewed on either side can never be stolen from the
  pipeline.
* ``cutover``: the new side becomes authoritative; values still missing there
  are read from the old side and copied across on access.
* ``drained``: the old side is confirmed empty and ordinary destructive reads
  resume.

De-queuing is idempotent across the two queues. Each message carries a stable
identity (its task id); a shared in-flight claim on both backends means two
independent workers can never execute the same message twice, and a message's
twin on the other queue is removed as soon as one copy is claimed. Two
additional guards make exactly-once robust:

* an in-process in-flight identity set rejects a twin popped while the original
  execution is still running (retries and deferred gate stages explicitly
  release their entry, so they are never blocked);
* once a task reaches a confirmed terminal state, any lingering copy of that
  message is dropped at dequeue time (``dequeue_terminal`` event) instead of
  being executed again.

Across separate worker processes the backend conditional write (Redis
SETNX/HSETNX) is the atomic synchronisation point, so the guarantee does not
rely on shared memory.

Terminal confirmation and the stage gate
----------------------------------------

:class:`~huey.contrib.cutover.CutoverHuey` writes an immutable confirmation
marker whenever a task reaches a final state (completion or a final error), on
both backends. Each pipeline edge is recorded, and a second stage only runs once
its parent's marker is readable. If the parent is not confirmed yet, the child
is visibly deferred and retried rather than started with missing input; viewing
a result never enqueues or starts anything.

Observability and resilience
----------------------------

Every state transition, result read (including which side served it and whether
it was destructive), gate retry and backend error is recorded as an event. Use
:meth:`~huey.contrib.cutover.DualStorage.status` for an aggregated snapshot and
:meth:`~huey.contrib.cutover.DualStorage.events` for the detailed history. A
briefly unreachable side is recorded rather than silently ignored; startup and
status reporting keep working, and :meth:`~huey.contrib.cutover.DualStorage.reload_state`
picks up a transition another process persisted once the side recovers.

Example
-------

.. code-block:: python

    from huey.storage import RedisStorage
    from huey.contrib.cutover import CutoverHuey

    huey = CutoverHuey(
        old_storage=RedisStorage('app', url='redis://old-redis:6379'),
        new_storage=RedisStorage('app', url='redis://new-redis:6379'))

    @huey.task()
    def first_stage(x):
        return x + 1

    @huey.task()
    def second_stage(x):
        return x * 10

    # Run normally on the old side, then begin dual-writing before the DNS /
    # connection cutover, flip authority, and finally mark the old side drained.
    huey.storage.begin_cutover()
    huey.storage.complete_cutover()
    huey.storage.mark_drained()

    pipeline = first_stage.s(1).then(second_stage)
    result = huey.enqueue(pipeline)

An end-to-end script that drives two real Redis instances through the whole
sequence and asserts the latency and backlog budgets lives at
``.feedback/cutover_integration.py``.
