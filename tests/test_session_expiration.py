"""Expiration-fidelity tests for the move between session caches.

These tests never touch a real Redis/memcached server. Instead they drive the
real :class:`~flask_session.cachelib.CacheLibSessionInterface` and
:class:`~flask_session.memcached.MemcachedSessionInterface` against two cache
body-doubles that share one controllable clock:

* :class:`RelativeTtlCache` stores a *relative* TTL like Redis (``set(ex=...)``).
* :class:`AbsoluteExpiryCache` stores an *absolute* expiration instant like
  memcached/cachelib (``0`` means "never expire").

The point is to prove a backend's whole-second TTL never rounds the lifetime
upward and never silently turns a short-lived session into a permanent one.
"""

from datetime import datetime, timedelta, timezone
import re

import flask
import flask_session
import pytest

from flask_session._utils import (
    compare_expirations,
    parse_cookie_expires,
    remaining_ttl,
    to_storage_ttl,
)
from flask_session.cachelib import CacheLibSessionInterface
from flask_session.memcached import MemcachedSessionInterface

FROZEN_NOW = datetime(2030, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
_MEMCACHED_ABSOLUTE_THRESHOLD = 2592000


def _cookie_expires(cookie_header):
    match = re.search(r"[Ee]xpires=([^;]+)", cookie_header)
    assert match is not None, cookie_header
    return parse_cookie_expires(match.group(1).strip())


class ControllableClock:
    """Deterministic clock shared by the app and every cache double."""

    def __init__(self, start: datetime):
        self.current = start

    def now(self) -> datetime:
        return self.current

    def advance(self, delta: timedelta) -> None:
        self.current = self.current + delta


class RelativeTtlCache:
    """Redis-style cache: keeps a relative, whole-second TTL per key.

    The promised absolute expiration is reconstructed from the controllable
    clock so callers can compare it with the cookie ``Expires`` value.
    """

    def __init__(self, clock: ControllableClock):
        self.clock = clock
        self._store = {}

    def set(self, key, value, timeout=None, ex=None, **kwargs):
        ttl = ex if ex is not None else timeout
        # A real backend rejects/ignores a non-positive relative TTL; the
        # production interface must never hand us 0 (which memcached/cachelib
        # would read as "never expire").
        assert isinstance(ttl, int) and ttl > 0
        self._store[key] = (value, self.clock.now(), ttl)
        return True

    def get(self, key):
        entry = self._store.get(key)
        if entry is None:
            return None
        value, stored_at, ttl = entry
        if self.clock.now() >= stored_at + timedelta(seconds=ttl):
            self._store.pop(key, None)
            return None
        return value

    def delete(self, key):
        self._store.pop(key, None)
        return True

    def ttl(self, key):
        return self._store[key][2]

    def promised_expiry(self, key):
        _, stored_at, ttl = self._store[key]
        return stored_at + timedelta(seconds=ttl)


class AbsoluteExpiryCache:
    """memcached/cachelib-style cache: keeps an absolute expiration instant.

    ``expires == 0`` deliberately means "never expire", mirroring the real
    backends, so a regression that passes a zero TTL is caught immediately.
    """

    def __init__(self, clock: ControllableClock):
        self.clock = clock
        self._store = {}

    def set(self, key, value, timeout=0, **kwargs):
        if timeout is None:
            timeout = 0
        if timeout > _MEMCACHED_ABSOLUTE_THRESHOLD:
            # Memcached convention: values past 30 days are absolute epochs.
            expires = datetime.fromtimestamp(timeout, tz=timezone.utc)
        elif timeout > 0:
            expires = self.clock.now() + timedelta(seconds=timeout)
        else:
            expires = 0
        self._store[key] = (value, expires)
        return True

    def get(self, key):
        entry = self._store.get(key)
        if entry is None:
            return None
        _, expires = entry
        if expires == 0:
            return entry[0]
        if expires > self.clock.now():
            return entry[0]
        self._store.pop(key, None)
        return None

    def delete(self, key):
        self._store.pop(key, None)
        return True

    def is_permanent(self, key):
        return key in self._store and self._store[key][1] == 0

    def promised_expiry(self, key):
        expires = self._store[key][1]
        assert expires != 0, "session was stored as never-expiring"
        return expires


def _build_app(clock, cache, session_type="cachelib", lifetime_seconds=None):
    app = flask.Flask(__name__)
    app.secret_key = "expiration-fidelity"
    config = {"SESSION_TYPE": session_type}
    if session_type == "cachelib":
        config["SESSION_CACHELIB"] = cache
    else:
        config["SESSION_MEMCACHED"] = cache
    app.config.update(config)
    if lifetime_seconds is not None:
        app.permanent_session_lifetime = timedelta(seconds=lifetime_seconds)

    @app.route("/set", methods=["POST"])
    def set_value():
        flask.session["value"] = flask.request.form["value"]
        return "ok"

    @app.route("/get")
    def get_value():
        return flask.session.get("value", "missing")

    flask_session.Session(app)

    # Pin the interface clock to the shared controllable clock. This drives
    # both get_storage_expiration() and the memcached absolute-timestamp branch.
    app.session_interface._now = clock.now
    return app


def _store_key(app, response):
    cookie = response.headers.get("Set-Cookie")
    sid = cookie.split(";")[0].split("=", 1)[1]
    return app.session_interface._get_store_id(sid), cookie


@pytest.mark.parametrize(
    "cache_factory",
    [RelativeTtlCache, AbsoluteExpiryCache],
)
def test_short_subsecond_ttl_is_not_stretched_to_permanent(cache_factory):
    clock = ControllableClock(FROZEN_NOW)
    cache = cache_factory(clock)
    app = _build_app(clock, cache, lifetime_seconds=0.4)

    client = app.test_client()
    response = client.post("/set", data={"value": "42"})
    key, cookie = _store_key(app, response)

    # The sub-second lifetime must be truncated to 1s, never 0/never-expire.
    assert to_storage_ttl(timedelta(seconds=0.4)) == 1
    assert cache.get(key) is not None
    if isinstance(cache, AbsoluteExpiryCache):
        assert cache.is_permanent(key) is False
        assert cache.promised_expiry(key) == FROZEN_NOW + timedelta(seconds=1)
    else:
        assert cache.ttl(key) == 1

    # Cross-check the browser deadline against the storage promise: the
    # quantization may shorten storage, but must not extend it beyond the
    # cookie by more than the one-second whole-TTL tolerance.
    cookie_expires = _cookie_expires(cookie)
    assert compare_expirations(cookie_expires, cache.promised_expiry(key))
    assert cache.promised_expiry(key) <= cookie_expires + timedelta(seconds=1)


@pytest.mark.parametrize(
    "cache_factory",
    [RelativeTtlCache, AbsoluteExpiryCache],
)
def test_boundary_read_just_before_and_after_expiry(cache_factory):
    clock = ControllableClock(FROZEN_NOW)
    cache = cache_factory(clock)
    app = _build_app(clock, cache, lifetime_seconds=2)

    client = app.test_client()
    response = client.post("/set", data={"value": "boundary"})
    key, _ = _store_key(app, response)
    if isinstance(cache, RelativeTtlCache):
        assert cache.ttl(key) == 2

    # Exercise the cache boundary directly so application-level refresh policy
    # does not mask the storage TTL: readable one second before, gone at/after.
    clock.advance(timedelta(seconds=1))
    assert cache.get(key) is not None

    clock.advance(timedelta(seconds=1))
    assert cache.get(key) is None


def test_refresh_each_request_renews_under_original_policy():
    # SESSION_REFRESH_EACH_REQUEST (Flask default) intentionally rewrites the
    # entry on every request; confirm that documented policy still works and
    # only ever re-promises the configured lifetime, never a longer one.
    clock = ControllableClock(FROZEN_NOW)
    cache = AbsoluteExpiryCache(clock)
    app = _build_app(clock, cache, lifetime_seconds=10)
    assert app.config["SESSION_REFRESH_EACH_REQUEST"] is True

    client = app.test_client()
    response = client.post("/set", data={"value": "r"})
    key, _ = _store_key(app, response)
    assert cache.promised_expiry(key) == FROZEN_NOW + timedelta(seconds=10)

    clock.advance(timedelta(seconds=4))
    assert client.get("/get").data == b"r"
    # The refresh moves the deadline forward by exactly the configured TTL
    # measured from the new reference instant, not beyond it.
    assert cache.promised_expiry(key) == clock.now() + timedelta(seconds=10)
    assert cache.is_permanent(key) is False


def test_normal_permanent_session_keeps_application_lifetime():
    clock = ControllableClock(FROZEN_NOW)
    cache = AbsoluteExpiryCache(clock)
    app = _build_app(clock, cache, lifetime_seconds=3600)

    client = app.test_client()
    response = client.post("/set", data={"value": "kept"})
    key, cookie = _store_key(app, response)

    assert cache.is_permanent(key) is False
    assert cache.promised_expiry(key) == FROZEN_NOW + timedelta(seconds=3600)

    cookie_expires = _cookie_expires(cookie)
    assert compare_expirations(cookie_expires, cache.promised_expiry(key))

    # Advancing well short of the lifetime keeps the session alive with the
    # original deadline; an unrelated read must not push the deadline out.
    clock.advance(timedelta(seconds=60))
    assert cache.get(key) is not None
    assert cache.promised_expiry(key) == FROZEN_NOW + timedelta(seconds=3600)


def test_memcached_long_lifetime_uses_controlled_absolute_timestamp():
    clock = ControllableClock(FROZEN_NOW)
    cache = AbsoluteExpiryCache(clock)
    app = _build_app(
        clock, cache, session_type="memcached", lifetime_seconds=2592000 + 100
    )
    assert isinstance(app.session_interface, MemcachedSessionInterface)

    client = app.test_client()
    response = client.post("/set", data={"value": "long"})
    key, _ = _store_key(app, response)

    expected = FROZEN_NOW + timedelta(seconds=2592000 + 100)
    assert cache.promised_expiry(key) == expected


def test_legacy_record_keeps_remaining_time_without_extending_login():
    clock = ControllableClock(FROZEN_NOW)
    # A legacy record only carries an already-promised expiration; it has no
    # absolute "created" timestamp of its own.
    legacy_expiry = FROZEN_NOW + timedelta(seconds=30)

    carry_over_ttl = remaining_ttl(legacy_expiry, now=clock.now())
    assert carry_over_ttl == 30

    # Re-store it in the new cache using that remainder, not a fresh lifetime.
    cache = AbsoluteExpiryCache(clock)
    cache.set("session:legacy", {"value": "old"}, timeout=carry_over_ttl)
    assert cache.promised_expiry("session:legacy") == legacy_expiry

    # Even with a generous app policy, the migrated record dies on its own
    # original deadline and gains no extra login time.
    clock.advance(timedelta(seconds=30))
    assert cache.get("session:legacy") is None


def test_cachelib_interface_is_used_for_cachelib_type():
    clock = ControllableClock(FROZEN_NOW)
    app = _build_app(clock, AbsoluteExpiryCache(clock))
    assert isinstance(app.session_interface, CacheLibSessionInterface)


@pytest.mark.parametrize(
    "lifetime,expected",
    [
        (timedelta(seconds=0.1), 1),
        (timedelta(seconds=0.9), 1),
        (timedelta(seconds=1.5), 1),  # truncated, never rounded up to 2
        (timedelta(seconds=30), 30),
        (timedelta(seconds=0), 1),
    ],
)
def test_storage_ttl_never_rounds_up_or_becomes_zero(lifetime, expected):
    assert to_storage_ttl(lifetime) == expected


def test_compare_expirations_tolerates_only_whole_second_quantization():
    cookie = FROZEN_NOW + timedelta(seconds=10)
    assert compare_expirations(cookie, cookie) is True
    assert compare_expirations(cookie, cookie + timedelta(seconds=1)) is True
    # Storage outliving the browser cookie by more than the TTL granularity is
    # exactly the "backend stretched the lifetime" regression we guard against.
    assert compare_expirations(cookie, cookie + timedelta(seconds=5)) is False
    # A shorter storage promise (sub-second truncation) is acceptable within
    # tolerance; it never grants extra time.
    assert compare_expirations(cookie, cookie - timedelta(seconds=1)) is True
