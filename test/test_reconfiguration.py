""" Tests for coordinated reconfiguration of shared resources.

The scenario under test is a single Nameko process where several entrypoints
share one small-device connection. Changing its run parameters must build a
candidate in place without disturbing already accepted work, must coalesce
concurrent validation signals into a single recovery, and must keep the
number of open/close operations and notifications auditable.
"""
import eventlet
import pytest
from mock import Mock

from nameko.extensions import DependencyProvider
from nameko.reconfiguration import SharedResource
from nameko.testing.utils import get_extension


class FakeConnection(object):
    """ Stand-in for a small-device connection. """

    def __init__(self, settings):
        self.settings = settings
        self.closed = False

    def __repr__(self):
        return "<FakeConnection settings={!r}>".format(self.settings)


class DeviceConnection(SharedResource):
    """ SharedResource that opens and closes :class:`FakeConnection`s. """

    def __init__(self):
        self.builds = []
        self.closed = []
        self.build_error = None
        self.build_delay = 0
        super(DeviceConnection, self).__init__()

    def build_resource(self, settings):
        self.builds.append(settings)
        if self.build_delay:
            eventlet.sleep(self.build_delay)
        if self.build_error is not None:
            raise self.build_error
        return FakeConnection(settings)

    def close_resource(self, resource):
        resource.closed = True
        self.closed.append(resource)


def make_resource():
    resource = DeviceConnection()
    resource.container = Mock()
    return resource


def activate(resource, settings):
    """ Force the lazy initial build and return the resource. """
    resource.reconfigure(settings)
    with resource.lease():
        pass
    return resource


# --------------------------------------------------------------------------- #
# sharing: one process-wide resource for every entrypoint / dependency
# --------------------------------------------------------------------------- #
class TestSharing(object):

    def test_single_instance_shared_by_all_deps(self, container_factory):

        class DeviceDependency(DependencyProvider):
            device = DeviceConnection()

        class Service(object):
            name = "service"
            dep_a = DeviceDependency()
            dep_b = DeviceDependency()
            dep_c = DeviceDependency()

        container = container_factory(Service, {})
        container.start()

        devices = [
            get_extension(container, DeviceDependency, attr_name=name).device
            for name in ("dep_a", "dep_b", "dep_c")
        ]
        # three entrypoints/dependencies share the very same resource
        assert devices[0] is devices[1] is devices[2]
        assert len(container.shared_extensions) == 1

    def test_lazy_build_only_when_actually_used(self):
        resource = make_resource()
        # never used -> nothing is opened and only used resources switch
        assert resource.active is None
        assert resource.open_count == 0
        assert resource.in_use is False

        resource.reconfigure({"host": "a"})
        assert resource.active is None
        assert resource.open_count == 0

        # the first lease triggers the build
        with resource.lease() as conn:
            assert conn.settings == {"host": "a"}
        assert resource.open_count == 1

    def test_concurrent_first_leases_build_once(self):
        resource = make_resource()
        resource.build_delay = 0.05
        resource.reconfigure({"host": "a"})

        results = []

        def first_lease():
            with resource.lease() as conn:
                results.append(conn)

        pool = eventlet.GreenPool(5)
        for _ in range(5):
            pool.spawn(first_lease)
        pool.waitall()

        # every concurrent first user shares the single, lazily built resource
        assert len(results) == 5
        assert all(conn is resource.active for conn in results)
        assert resource.open_count == 1
        assert resource.switch_count == 0


# --------------------------------------------------------------------------- #
# accepted work keeps a stable connection across a switch
# --------------------------------------------------------------------------- #
class TestStableLease(object):

    def test_lease_returns_active_resource(self):
        resource = make_resource()
        activate(resource, {"host": "a"})

        with resource.lease() as conn:
            assert isinstance(conn, FakeConnection)
            assert conn.settings == {"host": "a"}

    def test_in_flight_lease_keeps_old_connection_open_during_switch(self):
        resource = make_resource()
        activate(resource, {"host": "a"})

        with resource.lease() as old_conn:
            assert resource.in_use is True

            # a reconfiguration happens while work is in flight
            resource.reconfigure({"host": "b"})

            # the lease still holds the proven, stable connection...
            assert old_conn.closed is False
            # ...while new work already uses the freshly promoted one
            assert resource.active.settings == {"host": "b"}

        # only after the lease is released can the old generation be closed
        assert old_conn.closed is True
        assert resource.in_use is False

    def test_switch_promotes_candidate_only_when_valid(self):
        resource = make_resource()
        activate(resource, {"host": "a"})
        first = resource.active

        resource.reconfigure({"host": "b"})

        assert resource.active is not first
        assert resource.active.settings == {"host": "b"}
        assert first.closed is True
        assert resource.switch_count == 1


# --------------------------------------------------------------------------- #
# only the shared resource that is actually used participates in a switch
# --------------------------------------------------------------------------- #
class TestOnlyUsedResourcesSwitch(object):

    def test_unused_resource_does_not_open_or_switch(self):
        unused = make_resource()
        used = activate(make_resource(), {"host": "a"})

        with used.lease():
            used.reconfigure({"host": "b"})

        assert used.open_count == 2
        assert unused.open_count == 0
        assert unused.switch_count == 0
        assert unused.close_count == 0

    def test_repeated_identical_reconfigure_is_noop(self):
        resource = activate(make_resource(), {"host": "a"})

        for _ in range(5):
            resource.reconfigure({"host": "a"})

        assert resource.switch_count == 0
        assert resource.open_count == 1
        assert resource.close_count == 0


# --------------------------------------------------------------------------- #
# one validation signal must trigger a single, coalesced recovery
# --------------------------------------------------------------------------- #
class TestCoalescing(object):

    def test_concurrent_identical_signals_coalesce_into_one_build(self):
        resource = activate(make_resource(), {"host": "a"})
        resource.build_delay = 0.05

        def signal():
            resource.reconfigure({"host": "b"})

        # five validation signals from the same round fire at once
        greenthreads = [eventlet.spawn(signal) for _ in range(5)]
        for gt in greenthreads:
            gt.wait()

        # exactly one candidate is built and one switch happens
        assert resource.builds.count({"host": "b"}) == 1
        assert resource.switch_count == 1
        assert resource.open_count == 2

    def test_concurrent_distinct_signals_settle_on_latest(self):
        resource = activate(make_resource(), {"host": "a"})
        resource.build_delay = 0.02

        def signal(host):
            resource.reconfigure({"host": host})

        pool = eventlet.GreenPool(4)
        for host in ("b", "c", "d"):
            pool.spawn(signal, host)
        pool.waitall()

        # the active resource reflects the most recent requested settings
        assert resource.active.settings == {"host": "d"}
        # every successfully built resource is closed exactly once
        assert resource.open_count == resource.close_count + 1


# --------------------------------------------------------------------------- #
# a failed candidate never replaces the healthy active resource
# --------------------------------------------------------------------------- #
class TestCandidateFailure(object):

    def test_failed_candidate_leaves_active_untouched(self):
        resource = activate(make_resource(), {"host": "a"})
        healthy = resource.active

        resource.build_error = RuntimeError("device rejected settings")
        resource.reconfigure({"host": "b"})

        assert resource.active is healthy
        assert resource.failure_count == 1
        # nothing extra was opened, so there is nothing extra to close
        assert resource.open_count == 1
        assert resource.close_count == 0
        assert healthy.closed is False

        # a later valid reconfiguration recovers normally
        resource.build_error = None
        resource.reconfigure({"host": "c"})
        assert resource.active.settings == {"host": "c"}
        assert resource.switch_count == 1
        assert healthy.closed is True

    def test_first_build_failure_is_raised_to_the_caller(self):
        resource = make_resource()
        resource.reconfigure({"host": "a"})
        resource.build_error = RuntimeError("cannot open device")

        with pytest.raises(RuntimeError):
            with resource.lease():
                pass

        assert resource.active is None
        assert resource.failure_count == 1
        assert resource.open_count == 0

    def test_failure_emits_single_notification(self):
        resource = activate(make_resource(), {"host": "a"})

        failures = []
        resource.on_candidate_failure(
            lambda settings, exc: failures.append(settings))

        resource.build_error = RuntimeError("boom")
        resource.reconfigure({"host": "b"})

        assert failures == [{"host": "b"}]


# --------------------------------------------------------------------------- #
# notifications: zero duplicates, one per coalesced switch
# --------------------------------------------------------------------------- #
class TestNotifications(object):

    def test_one_switch_notification_regardless_of_signal_count(self):
        resource = activate(make_resource(), {"host": "a"})
        resource.build_delay = 0.05

        events = []
        resource.on_switch(
            lambda new, old, settings: events.append(settings))

        pool = eventlet.GreenPool(5)
        for _ in range(5):
            pool.spawn(resource.reconfigure, {"host": "b"})
        pool.waitall()

        assert events == [{"host": "b"}]

    def test_no_switch_notification_when_candidate_fails(self):
        resource = activate(make_resource(), {"host": "a"})

        events = []
        resource.on_switch(
            lambda new, old, settings: events.append(settings))

        resource.build_error = RuntimeError("boom")
        resource.reconfigure({"host": "b"})

        assert events == []

    def test_listener_exception_does_not_break_switch(self):
        resource = activate(make_resource(), {"host": "a"})

        def bad_listener(new, old, settings):
            raise RuntimeError("listener exploded")

        resource.on_switch(bad_listener)
        resource.reconfigure({"host": "b"})

        assert resource.active.settings == {"host": "b"}

    def test_switch_listener_may_lease_without_deadlocking(self):
        resource = activate(make_resource(), {"host": "a"})
        seen = []

        def leasing_listener(new, old, settings):
            # the listener runs outside the state lock, so it may lease the
            # freshly promoted resource without deadlocking
            with resource.lease() as conn:
                seen.append(conn.settings)

        resource.on_switch(leasing_listener)
        resource.reconfigure({"host": "b"})

        assert seen == [{"host": "b"}]


# --------------------------------------------------------------------------- #
# base class contract
# --------------------------------------------------------------------------- #
class TestBaseClassContract(object):

    def test_subclasses_must_implement_build_and_close(self):
        base = SharedResource()

        with pytest.raises(NotImplementedError):
            base.build_resource({})
        with pytest.raises(NotImplementedError):
            base.close_resource(object())

    def test_failure_listener_exception_is_isolated(self):
        resource = activate(make_resource(), {"host": "a"})

        def bad_failure_listener(settings, exc):
            raise RuntimeError("failure listener exploded")

        good = []
        resource.on_candidate_failure(bad_failure_listener)
        resource.on_candidate_failure(lambda settings, exc: good.append(settings))

        resource.build_error = RuntimeError("boom")
        resource.reconfigure({"host": "b"})

        # the failing listener does not stop the others or the failure path
        assert good == [{"host": "b"}]
        assert resource.failure_count == 1


# --------------------------------------------------------------------------- #
# open / close accounting
# --------------------------------------------------------------------------- #
class TestAccounting(object):

    def test_every_opened_resource_is_closed_exactly_once(self):
        resource = activate(make_resource(), {"host": "a"})
        resource.reconfigure({"host": "b"})
        resource.reconfigure({"host": "c"})

        resource.stop()

        assert resource.open_count == 3
        assert resource.close_count == 3
        assert all(conn.closed for conn in resource.closed)
        # each resource instance was closed a single time
        assert len(resource.closed) == len(set(resource.closed))

    def test_stop_closes_resource_held_by_retired_generation(self):
        resource = activate(make_resource(), {"host": "a"})

        with resource.lease() as old_conn:
            resource.reconfigure({"host": "b"})
            assert old_conn.closed is False
            resource.stop()

        assert old_conn.closed is True

    def test_stop_during_in_flight_build_still_balances(self):
        resource = activate(make_resource(), {"host": "a"})
        resource.build_delay = 0.1

        entered = eventlet.event.Event()

        def build():
            entered.send()
            resource.reconfigure({"host": "b"})

        gt = eventlet.spawn(build)
        entered.wait()
        resource.stop()
        gt.wait()

        # the candidate that finished after stop was still closed exactly once
        assert resource.open_count == resource.close_count

    def test_lease_after_stop_raises(self):
        resource = activate(make_resource(), {"host": "a"})
        resource.stop()

        with pytest.raises(RuntimeError):
            with resource.lease():
                pass

        # reconfigure is a no-op once stopped and builds nothing
        assert resource.reconfigure({"host": "b"}) is None
        assert resource.open_count == 1

    def test_open_close_balanced_under_repeated_switches(self):
        resource = activate(make_resource(), {"host": "h0"})
        for index in range(1, 10):
            resource.reconfigure({"host": "h{}".format(index)})

        # the active one remains open; all previous generations closed
        assert resource.open_count == 10
        assert resource.close_count == 9

        resource.stop()
        assert resource.close_count == 10

    def test_stale_candidate_is_discarded_and_counted(self):
        resource = activate(make_resource(), {"host": "a"})
        resource.build_delay = 0.05

        def first():
            resource.reconfigure({"host": "b"})

        gt = eventlet.spawn(first)
        # let the slow build for "b" get underway, then request "c"
        eventlet.sleep(0.01)
        resource.reconfigure({"host": "c"})
        gt.wait()

        assert resource.active.settings == {"host": "c"}
        # the stale "b" candidate was opened, then closed without becoming
        # active, so the books still balance
        assert resource.open_count == resource.close_count + 1


# --------------------------------------------------------------------------- #
# high-contention correctness: leases and switches under concurrency
# --------------------------------------------------------------------------- #
class TestConcurrencySafety(object):

    def test_no_use_of_closed_resource_and_balanced_accounting(self):
        resource = activate(make_resource(), {"v": 0})

        errors = []
        stop = eventlet.event.Event()

        def worker():
            for _ in range(300):
                try:
                    with resource.lease() as conn:
                        assert conn.closed is False
                        eventlet.sleep(0)
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

        def churner():
            version = 0
            while not stop.ready():
                version += 1
                resource.reconfigure({"v": version})
                eventlet.sleep(0)

        pool = eventlet.GreenPool(15)
        for _ in range(10):
            pool.spawn(worker)
        churner_thread = eventlet.spawn(churner)
        pool.waitall()
        stop.send("stop")
        churner_thread.wait()

        assert errors == []

        opened = resource.open_count
        # the active resource is still open; stop closes everything else
        assert resource.close_count == opened - 1
        resource.stop()
        assert resource.close_count == opened

    def test_first_build_not_starved_by_immediate_reconfiguration(self):
        resource = make_resource()
        resource.build_delay = 0.02
        resource.reconfigure({"v": 0})

        # reconfigure repeatedly before the first build can finish
        def churn_before_use():
            for version in range(1, 6):
                resource.reconfigure({"v": version})
                eventlet.sleep(0)

        gt = eventlet.spawn(churn_before_use)

        # the first lease must still obtain a usable, open resource
        with eventlet.Timeout(2):
            with resource.lease() as conn:
                assert conn.closed is False
        gt.wait()
        assert resource.active is not None


# --------------------------------------------------------------------------- #
# healthy entrypoint latency must not regress meaningfully during switching
# --------------------------------------------------------------------------- #
class TestHealthyPathPerformance(object):

    @staticmethod
    def _lease_p95(resource, iterations=2000):
        hub = eventlet.hubs.get_hub()
        samples = []
        for _ in range(iterations):
            start = hub.clock()
            with resource.lease():
                pass
            samples.append(hub.clock() - start)
        ordered = sorted(samples)
        index = int(round(0.95 * (len(ordered) - 1)))
        return ordered[index]

    def test_lease_p95_change_below_threshold_during_switching(self):
        # candidate builds are deliberately slow; a blocking implementation
        # would force every healthy lease to wait this long
        build_delay = 0.01

        # baseline: a quiet resource with no reconfiguration
        quiet = activate(make_resource(), {"host": "a"})
        quiet_p95 = self._lease_p95(quiet)

        # stressed: a resource constantly reconfiguring in the background
        resource = activate(make_resource(), {"host": "a"})
        resource.build_delay = build_delay

        stop = eventlet.event.Event()

        def churn():
            index = 0
            while not stop.ready():
                index += 1
                resource.reconfigure({"host": "h{}".format(index)})
                eventlet.sleep(0)

        churner = eventlet.spawn(churn)
        try:
            switching_p95 = self._lease_p95(resource)
        finally:
            stop.send("stop")
            churner.wait()

        # the healthy path never waits on a candidate build: its p95 is far
        # below the cost of a single slow build
        assert switching_p95 < build_delay / 10

        # and stays within 15% of the quiet path. The absolute floor absorbs
        # microsecond-level clock jitter so near-zero latencies cannot fail
        jitter_floor = 0.0005
        assert switching_p95 <= quiet_p95 * 1.15 + jitter_floor

    def test_healthy_leases_never_block_on_candidate_build(self):
        resource = activate(make_resource(), {"host": "a"})
        resource.build_delay = 0.1

        entered = eventlet.event.Event()

        def build_and_hold():
            entered.send()
            resource.reconfigure({"host": "b"})

        gt = eventlet.spawn(build_and_hold)
        entered.wait()

        # while the candidate is still being built, a healthy lease must be
        # served immediately from the active resource
        with eventlet.Timeout(0.05):
            with resource.lease() as conn:
                assert conn.settings == {"host": "a"}

        gt.wait()
        assert resource.active.settings == {"host": "b"}
