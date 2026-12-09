# -*- test-case-name: twisted._threads.test.test_team -*-
# Copyright (c) Twisted Matrix Laboratories.
# See LICENSE for details.

"""
Implementation of a L{Team} of workers; a thread-pool that can allocate work to
workers.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Callable

from zope.interface import implementer

from . import IWorker
from ._convenience import Quit
from ._ithreads import AlreadyQuit, IExclusiveWorker


class Statistics:
    """
    Statistics about a L{Team}'s current activity.

    @ivar idleWorkerCount: The number of idle workers.
    @type idleWorkerCount: L{int}

    @ivar busyWorkerCount: The number of busy workers.
    @type busyWorkerCount: L{int}

    @ivar backloggedWorkCount: The number of work items passed to L{Team.do}
        which have not yet been sent to a worker to be performed because not
        enough workers are available.
    @type backloggedWorkCount: L{int}
    """

    def __init__(
        self, idleWorkerCount: int, busyWorkerCount: int, backloggedWorkCount: int
    ) -> None:
        self.idleWorkerCount = idleWorkerCount
        self.busyWorkerCount = busyWorkerCount
        self.backloggedWorkCount = backloggedWorkCount


class ThreadPoolWorkItem:
    """
    A single unit of work queued in a L{Team}'s backlog.

    Instances of this class are what is handed to workers, so that a caller
    holding a reference to the work item can mark it as discarded before it
    has been dispatched.

    @ivar task: The 0-argument callable to run.
    @type task: 0-argument callable

    @ivar discarded: Whether this work item should be ignored.  Set to
        L{True} when a queued task is cancelled; a worker will not run a
        discarded task.
    @type discarded: L{bool}
    """

    def __init__(self, task: Callable[[], object]) -> None:
        self.task = task
        self.discarded = False

    def discard(self) -> None:
        """
        Mark this work item as no longer wanted.
        """
        self.discarded = True

    def __call__(self) -> None:
        """
        Run this work item's task.
        """
        self.task()


@implementer(IWorker)
class Team:
    """
    A composite L{IWorker} implementation.

    @ivar _quit: A L{Quit} flag indicating whether this L{Team} has been quit
        yet.  This may be set by an arbitrary thread since L{Team.quit} may be
        called from anywhere.

    @ivar _coordinator: the L{IExclusiveWorker} coordinating access to this
        L{Team}'s internal resources.

    @ivar _createWorker: a callable that will create new workers.

    @ivar _logException: a 0-argument callable called in an exception context
        when there is an unhandled error from a task passed to L{Team.do}

    @ivar _idle: a L{set} of idle workers.

    @ivar _busyCount: the number of workers currently busy.

    @ivar _pending: a C{deque} of L{ThreadPoolWorkItem}s - work passed to
        L{Team.do} - that are outstanding.  A work item records whether its
        task has been discarded, so that cancelled work which is still
        backlogged can be skipped instead of occupying a worker slot.

    @ivar _shouldQuitCoordinator: A flag indicating that the coordinator should
        be quit at the next available opportunity.  Unlike L{Team._quit}, this
        flag is only set by the coordinator.

    @ivar _toShrink: the number of workers to shrink this L{Team} by at the
        next available opportunity; set in the coordinator.
    """

    def __init__(
        self,
        coordinator: IExclusiveWorker,
        createWorker: Callable[[], IWorker | None],
        logException: Callable[[], None],
    ):
        """
        @param coordinator: an L{IExclusiveWorker} which will coordinate access
            to resources on this L{Team}; that is to say, an
            L{IExclusiveWorker} whose C{do} method ensures that its given work
            will be executed in a mutually exclusive context, not in parallel
            with other work enqueued by C{do} (although possibly in parallel
            with the caller).

        @param createWorker: A 0-argument callable that will create an
            L{IWorker} to perform work.

        @param logException: A 0-argument callable called in an exception
            context when the work passed to C{do} raises an exception.
        """
        self._quit = Quit()
        self._coordinator = coordinator
        self._createWorker = createWorker
        self._logException = logException

        # Don't touch these except from the coordinator.
        self._idle: set[IWorker] = set()
        self._busyCount = 0
        self._pending: deque[ThreadPoolWorkItem] = deque()
        self._shouldQuitCoordinator = False
        self._toShrink = 0

    def statistics(self) -> Statistics:
        """
        Gather information on the current status of this L{Team}.

        @return: a L{Statistics} describing the current state of this L{Team}.
        """
        return Statistics(len(self._idle), self._busyCount, len(self._pending))

    def grow(self, n: int) -> None:
        """
        Increase the the number of idle workers by C{n}.

        Newly created workers are immediately used to drain any backlogged
        work, if there is any.

        @param n: The number of new idle workers to create.
        @type n: L{int}
        """
        self._quit.check()

        @self._coordinator.do
        def createOneWorker() -> None:
            for x in range(n):
                worker = self._createWorker()
                if worker is None:
                    return
                self._recycleWorker(worker)

    def cancelShrink(self, n: int) -> None:
        """
        Forget up to C{n} previously requested worker shutdowns.

        This is used when the pool's limit is raised again before workers
        that were marked for shutdown have finished their current work, so
        that restoring capacity also restores the workers which were about
        to be retired.

        @param n: The maximum number of pending shutdowns to cancel.
        @type n: L{int}
        """
        self._quit.check()

        @self._coordinator.do
        def forgetShrinks() -> None:
            self._toShrink = max(0, self._toShrink - n)

    def pendingShrinkCount(self) -> int:
        """
        The number of workers which are marked to quit as soon as they
        become idle.

        @return: the number of scheduled retirements not yet carried out.
        @rtype: L{int}
        """
        return self._toShrink

    def effectiveWorkerCount(self) -> int:
        """
        The number of workers, counting only those which are not already
        scheduled to retire.

        Workers which are busy when a shrink is requested count against the
        limit until they actually quit; subtracting them here lets a later
        increase of the limit cancel their retirement and keep them.

        @return: the number of workers which survive any pending shrink.
        @rtype: L{int}
        """
        return len(self._idle) + self._busyCount - self._toShrink

    def discard(self, item: ThreadPoolWorkItem) -> None:
        """
        Prevent C{item} from being run if it has not started yet.

        This is a best-effort operation: if the item's task is already
        executing it is allowed to finish, since a Python thread cannot be
        safely interrupted.  If the item is only queued, either in this
        L{Team}'s backlog or in a worker's own queue, it is skipped.

        @param item: The work item to discard.
        @type item: L{ThreadPoolWorkItem}
        """
        item.discard()
        if self._quit.isSet:
            return
        try:
            self._coordinator.do(lambda: self._dropItemNow(item))
        except AlreadyQuit:
            # The pool is shutting down; there is nothing left to clean up.
            pass

    def _dropItemNow(self, item: ThreadPoolWorkItem) -> None:
        """
        Remove C{item} from the backlog if it is still there.  The item has
        already been marked as discarded by L{Team.discard}, so a worker
        which has received it will skip it as well.

        @param item: The work item to remove.
        @type item: L{ThreadPoolWorkItem}
        """
        try:
            self._pending.remove(item)
        except ValueError:
            pass

    def shrink(self, n: int | None = None) -> None:
        """
        Decrease the number of idle workers by C{n}.

        @param n: The number of idle workers to shut down, or L{None} (or
            unspecified) to shut down all workers.
        @type n: L{int} or L{None}
        """
        self._quit.check()
        self._coordinator.do(lambda: self._quitIdlers(n))

    def _quitIdlers(self, n: int | None = None) -> None:
        """
        The implmentation of C{shrink}, performed by the coordinator worker.

        @param n: see L{Team.shrink}
        """
        if n is None:
            n = len(self._idle) + self._busyCount
        for x in range(n):
            if self._idle:
                self._idle.pop().quit()
            else:
                self._toShrink += 1
        if self._shouldQuitCoordinator and self._busyCount == 0:
            self._coordinator.quit()

    def do(self, task: Callable[[], object]) -> ThreadPoolWorkItem:
        """
        Perform some work in a worker created by C{createWorker}.

        @param task: the callable to run

        @return: a L{ThreadPoolWorkItem} which can be passed to
            L{Team.discard} to prevent this task from running, if it has not
            started yet.
        """
        self._quit.check()
        item = ThreadPoolWorkItem(task)
        self._coordinator.do(lambda: self._coordinateThisTask(item))
        return item

    def _coordinateThisTask(self, item: ThreadPoolWorkItem) -> None:
        """
        Select a worker to dispatch to, either an idle one or a new one, and
        perform the work of C{item}.

        This method should run on the coordinator worker.

        @param item: the work item to dispatch
        @type item: L{ThreadPoolWorkItem}
        """
        self._dropDiscardedFromBacklog()
        worker = self._idle.pop() if self._idle else self._createWorker()
        if worker is None:
            # The createWorker method may return None if we're out of resources
            # to create workers.
            self._pending.append(item)
            return
        not_none_worker = worker
        self._busyCount += 1

        @worker.do
        def doWork() -> None:
            try:
                if not item.discarded:
                    item()
            except BaseException:
                self._logException()

            @self._coordinator.do
            def idleAndPending() -> None:
                self._busyCount -= 1
                self._recycleWorker(not_none_worker)

    def _dropDiscardedFromBacklog(self) -> None:
        """
        Remove any backlogged work items which have already been discarded.

        This is called from the coordinator before selecting work off the
        backlog, so that a task which was cancelled while it was waiting
        can never be handed to a worker.
        """
        while self._pending and self._pending[0].discarded:
            self._pending.popleft()

    def _recycleWorker(self, worker: IWorker) -> None:
        """
        Called only from coordinator.

        Recycle the given worker into the idle pool.

        @param worker: a worker created by C{createWorker} and now idle.
        @type worker: L{IWorker}
        """
        self._idle.add(worker)
        if self._pending:
            self._dropDiscardedFromBacklog()
        if self._pending:
            # Re-try the first enqueued thing.
            # (Explicitly do _not_ honor _quit.)
            self._coordinateThisTask(self._pending.popleft())
        elif self._shouldQuitCoordinator:
            self._quitIdlers()
        elif self._toShrink > 0:
            self._toShrink -= 1
            self._idle.remove(worker)
            worker.quit()

    def quit(self) -> None:
        """
        Stop doing work and shut down all idle workers.
        """
        self._quit.set()
        # In case all the workers are idle when we do this.

        @self._coordinator.do
        def startFinishing() -> None:
            self._shouldQuitCoordinator = True
            self._quitIdlers()
