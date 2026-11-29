"""End-to-end checks for the session read-path diagnostics.

These tests use an in-memory fake storage client (duck-typed like a
memcached client), so they need no external service. They verify the three
separate views required for on-call monitoring:

* the result the end user receives,
* the public on-call log (error category + correlation, no raw record),
* the gated internal diagnostic (full store id + bounded fragment).
"""

import logging
from contextlib import contextmanager

import flask
import pytest

from flask_session._diagnostics import (
    CORRELATION_LENGTH,
    INTERNAL_LOGGER_NAME,
    SESSION_DECODE_FAILED,
    SESSION_NOT_FOUND,
    SESSION_SIGNATURE_INVALID,
    SESSION_STORAGE_FAILED,
    SESSION_STORAGE_RETRY,
    correlation_ref,
)
from flask_session.memcached import MemcachedSessionInterface
import flask_session._utils as utils_mod


COOKIE_NAME = "session"
# Not valid msgpack, json, or pickle data, so every decoder must reject it.
CORRUPT_RECORD = b"\xff\xff\xff\xff not a real session record " + b"x" * 80


class FakeCache:
    """Minimal get/set/delete storage backed by a dict."""

    def __init__(self):
        self.store = {}
        self.get_error = None
        self.get_calls = 0
        self.deleted = []

    def get(self, key):
        self.get_calls += 1
        if self.get_error is not None:
            raise self.get_error
        return self.store.get(key)

    def set(self, key, value, timeout):
        self.store[key] = value
        return True

    def delete(self, key):
        self.deleted.append(key)
        self.store.pop(key, None)
        return True


def create_app(client, diagnostics=False, fragment_limit=None, use_signer=False):
    app = flask.Flask(__name__)
    app.secret_key = "test-secret-key"
    app.config.update(
        SESSION_COOKIE_NAME=COOKIE_NAME,
        SESSION_SERIALIZATION_FORMAT="json",
        SESSION_PERMANENT=False,
        SESSION_USE_SIGNER=use_signer,
        SESSION_DIAGNOSTICS=diagnostics,
    )
    if fragment_limit is not None:
        app.config["SESSION_DIAGNOSTICS_MAX_FRAGMENT_BYTES"] = fragment_limit

    @app.route("/set", methods=["POST"])
    def set_value():
        flask.session["value"] = flask.request.form["value"]
        return "value set"

    @app.route("/get")
    def get_value():
        return flask.session.get("value", "no value set")

    app.session_interface = MemcachedSessionInterface(
        app=app, client=client, use_signer=use_signer
    )
    return app


def set_session_cookie(client_app, cache, value="44"):
    test_client = client_app.test_client()
    response = test_client.post("/set", data={"value": value})
    cookie = next(
        header.split(";", 1)[0]
        for header in response.headers.getlist("Set-Cookie")
        if header.startswith(COOKIE_NAME + "=")
    )
    sid = cookie.split("=", 1)[1]
    interface = client_app.session_interface
    raw_sid = interface._unsign(client_app, sid) if interface.use_signer else sid
    store_id = interface._get_store_id(raw_sid)
    assert cache.store[store_id] is not None
    return test_client, sid, store_id


def request_with_cookie(app, sid):
    test_client = app.test_client()
    test_client.set_cookie(COOKIE_NAME, sid, domain="localhost")
    return test_client.get("/get")


def public_messages(caplog):
    return [
        record.getMessage()
        for record in caplog.records
        if record.name != INTERNAL_LOGGER_NAME
        and "session event=" in record.getMessage()
    ]


def internal_records(caplog):
    return [record for record in caplog.records if record.name == INTERNAL_LOGGER_NAME]



@contextmanager
def capture_session_logs(caplog):
    # Root-level DEBUG capture covers both the app logger and the gated
    # internal logger; assertions filter records by message and logger name.
    with caplog.at_level(logging.DEBUG):
        yield


@pytest.fixture(autouse=True)
def no_retry_delay(monkeypatch):
    monkeypatch.setattr(utils_mod.time, "sleep", lambda *_args: None)


def test_normal_sample_succeeds_silently(caplog):
    cache = FakeCache()
    app = create_app(cache)

    with capture_session_logs(caplog):
        client, _sid, store_id = set_session_cookie(app, cache)
        response = client.get("/get")

    assert response.data == b"44"
    messages = public_messages(caplog)
    assert not [msg for msg in messages if "session event=" in msg]
    assert internal_records(caplog) == []


def test_missing_session_relogin_is_distinct(caplog):
    cache = FakeCache()
    app = create_app(cache)
    _client, sid, store_id = set_session_cookie(app, cache)
    cache.store.clear()

    with capture_session_logs(caplog):
        response = request_with_cookie(app, sid)

    # User is treated as a fresh (logged-out) session, not a hard error.
    assert response.status_code == 200
    assert response.data == b"no value set"

    messages = public_messages(caplog)
    assert any(
        f"event={SESSION_NOT_FOUND}" in msg
        and f"correlation={correlation_ref(store_id)}" in msg
        for msg in messages
    )
    # The full storage key and any record bytes stay out of the public log.
    assert all(store_id not in msg for msg in messages)
    assert internal_records(caplog) == []


def test_decode_failure_relogin_differs_from_missing(caplog):
    cache = FakeCache()
    app = create_app(cache)
    _client, sid, store_id = set_session_cookie(app, cache)
    cache.store[store_id] = CORRUPT_RECORD

    with capture_session_logs(caplog):
        response = request_with_cookie(app, sid)

    # Decode failures also recover into a fresh session, but must be logged
    # under their own category so on-call can tell them apart.
    assert response.status_code == 200
    assert response.data == b"no value set"
    assert store_id in cache.deleted

    messages = public_messages(caplog)
    decode_logs = [msg for msg in messages if f"event={SESSION_DECODE_FAILED}" in msg]
    assert len(decode_logs) == 1
    assert f"correlation={correlation_ref(store_id)}" in decode_logs[0]
    assert "error_type=" in decode_logs[0]
    assert f"record_bytes={len(CORRUPT_RECORD)}" in decode_logs[0]
    assert not any(f"event={SESSION_NOT_FOUND}" in msg for msg in messages)

    # No raw record, no full storage key in the public channel.
    assert all(CORRUPT_RECORD.hex() not in msg for msg in messages)
    assert all(store_id not in msg for msg in messages)
    # Correlation is a truncated hash, not the id itself.
    assert correlation_ref(store_id) != store_id
    assert len(correlation_ref(store_id)) == CORRELATION_LENGTH
    assert internal_records(caplog) == []


def test_internal_diagnostics_gated_and_fragment_bounded(caplog):
    cache = FakeCache()
    app = create_app(cache, diagnostics=True, fragment_limit=16)
    _client, sid, store_id = set_session_cookie(app, cache)
    cache.store[store_id] = CORRUPT_RECORD

    with capture_session_logs(caplog):
        response = request_with_cookie(app, sid)

    assert response.status_code == 200
    internal = internal_records(caplog)
    assert len(internal) == 1
    message = internal[0].getMessage()
    assert f"'store_id': '{store_id}'" in message
    assert f"'correlation': '{correlation_ref(store_id)}'" in message
    assert f"'record_bytes': {len(CORRUPT_RECORD)}" in message
    # Only the approved prefix is exposed, and it is hex-encoded.
    assert f"'fragment_hex': '{CORRUPT_RECORD[:16].hex()}'" in message
    assert CORRUPT_RECORD[16:].hex() not in message

    # The public channel still contains no fragment or full key.
    public = public_messages(caplog)
    assert all("fragment_hex" not in msg for msg in public)
    assert all(store_id not in msg for msg in public)


def test_storage_failure_retries_then_raises_without_raw_data(caplog):
    cache = FakeCache()
    app = create_app(cache)
    _client, sid, store_id = set_session_cookie(app, cache)
    cache.get_error = ConnectionError("simulated storage outage")

    with capture_session_logs(caplog):
        response = request_with_cookie(app, sid)

    # Exhausted retries surface as a server error rather than a re-login.
    assert response.status_code == 500
    assert cache.get_calls == 3

    messages = public_messages(caplog)
    retry_logs = [msg for msg in messages if f"event={SESSION_STORAGE_RETRY}" in msg]
    failure_logs = [msg for msg in messages if f"event={SESSION_STORAGE_FAILED}" in msg]
    assert len(retry_logs) == 2
    assert len(failure_logs) == 1
    assert all(f"correlation={correlation_ref(store_id)}" in msg for msg in retry_logs)
    assert "error_type=ConnectionError" in failure_logs[0]
    assert "attempts=3" in failure_logs[0]
    # Exception text (which could carry backend detail) is not logged.
    assert all("simulated storage outage" not in msg for msg in messages)
    assert internal_records(caplog) == []


def test_decode_error_is_not_retried(caplog, monkeypatch):
    cache = FakeCache()
    app = create_app(cache)
    _client, sid, store_id = set_session_cookie(app, cache)
    cache.store[store_id] = CORRUPT_RECORD

    sleep_calls = []
    monkeypatch.setattr(utils_mod.time, "sleep", lambda *_: sleep_calls.append(1))
    with capture_session_logs(caplog):
        response = request_with_cookie(app, sid)

    assert response.status_code == 200
    assert cache.get_calls == 1
    assert sleep_calls == []
    assert not any(
        f"event={SESSION_STORAGE_RETRY}" in msg for msg in public_messages(caplog)
    )


def test_invalid_signature_is_own_category(caplog):
    cache = FakeCache()
    app = create_app(cache, use_signer=True)
    _client, sid, _store_id = set_session_cookie(app, cache)
    tampered_sid = sid + "tampered"

    with capture_session_logs(caplog):
        response = request_with_cookie(app, tampered_sid)

    assert response.status_code == 200
    assert response.data == b"no value set"
    messages = public_messages(caplog)
    assert any(
        f"event={SESSION_SIGNATURE_INVALID}" in msg
        and f"correlation={correlation_ref(tampered_sid)}" in msg
        for msg in messages
    )
    assert internal_records(caplog) == []
