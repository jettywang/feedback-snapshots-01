'''
Coordinated reconfiguration for shared resources.

A :class:`SharedResource` is a :class:`~nameko.extensions.SharedExtension`
that owns a single, process-wide connection (or any other expensive resource)
which is shared between every entrypoint and dependency in a container.

When the connection parameters change, the resource is *reconfigured* rather
than torn down. A candidate is built with the new settings in the background
while already accepted work keeps using the stable, active connection. Only
when the candidate is proven valid does it take over, at which point the old
generation is retired and closed once every in-flight user has released it.

Concurrent reconfiguration requests are coalesced into a single switch so
that one validation signal can never trigger several independent recoveries.
'''
from __future__ import absolute_import

from contextlib import contextmanager
from logging import getLogger

from eventlet.semaphore import Semaphore

from nameko.extensions import SharedExtension


_log = getLogger(__name__)


class SharedResource(SharedExtension):
    """ A :class:`~nameko.extensions.SharedExtension` that holds one active
    resource and coordinates its replacement when its settings change.

    Subclasses describe the concrete resource by implementing
    :meth:`build_resource` and :meth:`close_resource`.
    """

    def __init__(self):
        # settings describing the active and the desired resource
        self._settings = None

        # the active, proven-valid resource and its generation number
        self._active = None
        self._active_settings = None
        self._generation = 0

        # every generation that may still be referenced, keyed by generation
        # number, mapping to ``[resource, reference_count]``
        self._generations = {}
        # reverse lookup so a released lease can find its generation
        self._resource_generations = {}

        # serialises every mutation of the state above
        self._state_lock = Semaphore()
        # serialises the build/promote part of a switch so that concurrent
        # requests are coalesced into a single recovery
        self._switch_lock = Semaphore()
        # exception raised by the most recent failed build, if any
        self._last_build_error = None

        # lifecycle notifications
        self._switch_listeners = set()
        self._failure_listeners = set()

        # set once `stop()` has run; no resource may be built afterwards
        self._closed = False

        # auditable counters
        self.open_count = 0
        self.close_count = 0
        self.switch_count = 0
        self.failure_count = 0

        super(SharedResource, self).__init__()

    # ------------------------------------------------------------------ #
    # subclass hooks
    # ------------------------------------------------------------------ #
    def build_resource(self, settings):
        """ Build and return a new resource using ``settings``.

        Raise an exception to signal that the candidate is invalid. The
        active resource is left untouched in that case. Subclasses must
        implement this.
        """
        raise NotImplementedError(
            "{} must implement `build_resource`".format(
                type(self).__name__))

    def close_resource(self, resource):
        """ Close a resource that is no longer needed.

        Called exactly once per successfully built resource, either when the
        last user releases a retired generation or when the extension stops.
        Subclasses must implement this.
        """
        raise NotImplementedError(
            "{} must implement `close_resource`".format(
                type(self).__name__))

    # ------------------------------------------------------------------ #
    # notifications
    # ------------------------------------------------------------------ #
    def on_switch(self, listener):
        """ Register ``listener`` to be called after every successful switch.

        The listener receives ``(new_resource, old_resource, new_settings)``.
        Each coalesced switch results in exactly one notification, regardless
        of how many reconfiguration requests triggered it.
        """
        self._switch_listeners.add(listener)
        return listener

    def on_candidate_failure(self, listener):
        """ Register ``listener`` to be called when a candidate fails.

        The listener receives ``(settings, exc)``. A failed candidate never
        replaces the active resource, so each failed build yields exactly one
        failure notification.
        """
        self._failure_listeners.add(listener)
        return listener

    def _notify_switch(self, new_resource, old_resource, settings):
        for listener in list(self._switch_listeners):
            try:
                listener(new_resource, old_resource, settings)
            except Exception:
                _log.exception(
                    "switch listener %r raised", listener)

    def _notify_failure(self, settings, exc):
        for listener in list(self._failure_listeners):
            try:
                listener(settings, exc)
            except Exception:
                _log.exception(
                    "failure listener %r raised", listener)

    # ------------------------------------------------------------------ #
    # reconfiguration
    # ------------------------------------------------------------------ #
    def reconfigure(self, settings):
        """ Request that the resource be rebuilt using ``settings``.

        If the resource has never been built the settings are simply recorded
        and the resource is created lazily on first use. If ``settings`` are
        identical to the active settings this is a no-op, so repeated
        validation signals in the same round do nothing.

        Returns the active resource once the switch has completed, or the
        untouched active resource if the candidate failed.
        """
        with self._state_lock:
            if self._closed:
                return None
            self._settings = settings
            if self._active is None:
                # lazy resource: nothing to tear down, build on first lease
                return None
        return self._switch()

    def _switch(self):
        """ Build a candidate for the current settings and promote it if
        valid, coalescing concurrent requests into a single recovery.

        The switch lock is held for the whole build-and-promote sequence, so
        concurrent requests run one at a time and a request whose settings
        already match the active resource is a cheap no-op rather than a
        second, independent recovery.
        """
        with self._switch_lock:
            with self._state_lock:
                settings = self._settings
                # a duplicate signal in the same round: the active resource
                # already matches, so there is nothing to recover
                if (
                    self._active is not None
                    and self._active_settings == settings
                ):
                    return self._active

            # build without holding the state lock so that healthy users can
            # keep acquiring the active resource while the candidate is built
            try:
                candidate = self.build_resource(settings)
            except Exception as exc:
                with self._state_lock:
                    self.failure_count += 1
                    self._last_build_error = exc
                # a failed candidate is never opened, so there is nothing to
                # close and the active resource is left untouched
                self._notify_failure(settings, exc)
                return self._active

            with self._state_lock:
                self._last_build_error = None
                # every successfully built resource counts as one open
                self.open_count += 1

                # `stop()` ran while the candidate was being built; close it so
                # that every opened resource is still accounted for exactly
                # once, rather than resurrecting a torn-down resource
                if self._closed:
                    self._resource_generations.pop(candidate, None)
                    self.close_resource(candidate)
                    self.close_count += 1
                    return None

                old_resource = self._active
                # a newer request may have arrived while we were building. If
                # we already hold an active resource the stale candidate is
                # discarded; but when nothing is active yet the candidate is
                # promoted anyway so the first build can never be starved by
                # a stream of reconfiguration requests.
                if self._settings != settings and old_resource is not None:
                    self._discard_locked(candidate)
                    return old_resource

                self._generation += 1
                generation = self._generation
                self._generations[generation] = [candidate, 0]
                self._resource_generations[candidate] = generation

                self._active = candidate
                self._active_settings = settings
                # the initial build establishes the resource but is not a
                # switch; only replacing an existing active one counts
                if old_resource is not None:
                    self.switch_count += 1

                self._retire_locked(old_resource)

            # notify outside the state lock so a listener may itself call
            # `lease` or `reconfigure` without deadlocking
            self._notify_switch(candidate, old_resource, settings)
            return candidate

    # ------------------------------------------------------------------ #
    # leasing
    # ------------------------------------------------------------------ #
    @contextmanager
    def lease(self):
        """ Yield the active resource for the duration of a unit of work.

        The resource is created lazily on the first lease. A resource handed
        out by a lease is never closed underneath it, even if a switch retires
        its generation in the meantime.
        """
        resource = self._acquire()
        try:
            yield resource
        finally:
            self._release(resource)

    def _acquire(self):
        with self._state_lock:
            if self._closed:
                raise RuntimeError(
                    "{} has been stopped".format(type(self).__name__))

        # fast path: the resource already exists
        with self._state_lock:
            if self._active is not None:
                generation = self._resource_generations[self._active]
                self._generations[generation][1] += 1
                return self._active

        # first use: build the resource for the current settings. Concurrent
        # first acquisitions are coalesced inside `_switch`, and the first
        # successfully built candidate is always promoted, so after this call
        # the resource either exists or the build failure is surfaced.
        self._switch()

        with self._state_lock:
            if self._active is None:
                raise self._last_build_error
            generation = self._resource_generations[self._active]
            self._generations[generation][1] += 1
            return self._active

    def _release(self, resource):
        with self._state_lock:
            generation = self._resource_generations.get(resource)
            # `stop()` may already have torn the generations down
            if generation is None:
                return
            entry = self._generations[generation]
            entry[1] -= 1
            if entry[1] == 0 and resource is not self._active:
                # last user of a retired generation released it
                del self._generations[generation]
                del self._resource_generations[resource]
                resource_to_close = resource
            else:
                resource_to_close = None

        if resource_to_close is not None:
            self.close_resource(resource_to_close)
            self.close_count += 1

    # ------------------------------------------------------------------ #
    # teardown
    # ------------------------------------------------------------------ #
    def _discard_locked(self, resource):
        """ Close a built resource that was never promoted to active. """
        # the candidate was never registered in the generation map
        self._resource_generations.pop(resource, None)
        self.close_resource(resource)
        self.close_count += 1

    def _retire_locked(self, resource):
        """ Mark ``resource`` as no longer active.

        It is closed immediately if nobody holds a lease, otherwise it stays
        alive until the last lease is released.
        """
        if resource is None:
            return
        generation = self._resource_generations[resource]
        if self._generations[generation][1] == 0:
            del self._generations[generation]
            del self._resource_generations[resource]
            self.close_resource(resource)
            self.close_count += 1

    def stop(self):
        """ Close every resource that has not already been closed. """
        with self._state_lock:
            self._closed = True
            resources = [
                resource
                for resource, _refcount in list(self._generations.values())
            ]
            self._generations = {}
            self._resource_generations = {}
            self._active = None

        for resource in resources:
            self.close_resource(resource)
            self.close_count += 1

        super(SharedResource, self).stop()

    # ------------------------------------------------------------------ #
    # introspection
    # ------------------------------------------------------------------ #
    @property
    def active(self):
        return self._active

    @property
    def in_use(self):
        """ True if at least one generation currently has an open lease. """
        with self._state_lock:
            return any(
                refcount > 0
                for _resource, refcount in self._generations.values()
            )
