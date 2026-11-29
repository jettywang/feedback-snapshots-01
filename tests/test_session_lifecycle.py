"""Regression tests for permission narrowing and logout on the normal request path.

These tests freeze time and use a recording session store so each request can be
checked at all three layers that matter:

* the response (``Set-Cookie`` and the permission summary returned by the view),
* what the storage backend actually read, wrote, or deleted, and
* what the next request sees when the cookie is replayed through ``open_session``.

A successful response and ``session.modified == True`` are deliberately not enough
to pass: the assertions inspect the stored payload and its expiry as well.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from typing import Any

import flask
import pytest
from flask import Flask
from flask_session.base import ServerSideSession, ServerSideSessionInterface
from werkzeug.http import parse_date

SESSION_COOKIE = "session"
SESSION_LIFETIME = timedelta(days=30)


class FrozenClock:
    """A manually advanced clock shared by Flask's cookie code and the store."""

    def __init__(self, current: datetime) -> None:
        self.current = current

    def now(self, tz: timezone | None = None) -> datetime:
        if tz is None:
            return self.current.astimezone(timezone.utc).replace(tzinfo=None)
        return self.current.astimezone(tz)

    def advance(self, delta: timedelta) -> None:
        self.current += delta


def frozen_datetime_type(clock: FrozenClock) -> type[datetime]:
    class FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz: timezone | None = None) -> datetime:
            return clock.now(tz)

    return FrozenDateTime


@dataclass(frozen=True)
class StorageRecord:
    data: dict[str, Any]
    expires: datetime


@dataclass(frozen=True)
class StorageOperation:
    action: str
    store_id: str
    data: dict[str, Any] | None = None
    expires: datetime | None = None
    existed: bool | None = None


@dataclass
class CookieUpdate:
    value: str
    expires: datetime | None
    max_age: int | None
    header: str

    @property
    def deletes_cookie(self) -> bool:
        if self.max_age == 0:
            return True
        return self.expires is not None and self.expires <= datetime(
            1970, 1, 2, tzinfo=timezone.utc
        )


class RecordingSession(ServerSideSession):
    pass


class RecordingSessionInterface(ServerSideSessionInterface):
    """A TTL-style backend that records every read, write, and delete."""

    session_class = RecordingSession
    ttl = True

    def __init__(self, app: Flask, clock: FrozenClock) -> None:
        self.clock = clock
        self.records: dict[str, StorageRecord] = {}
        self.operations: list[StorageOperation] = []
        super().__init__(app, permanent=True, serialization_format="json")

    def _retrieve_session_data(self, store_id: str) -> dict[str, Any] | None:
        record = self.records.get(store_id)
        self.operations.append(
            StorageOperation(
                "read",
                store_id,
                data=copy.deepcopy(record.data) if record else None,
                expires=record.expires if record else None,
                existed=record is not None,
            )
        )
        if record is None or record.expires <= self.clock.now(timezone.utc):
            return None
        return copy.deepcopy(record.data)

    def _upsert_session(
        self, session_lifetime: timedelta, session: ServerSideSession, store_id: str
    ) -> None:
        record = StorageRecord(
            data=copy.deepcopy(dict(session)),
            expires=self.clock.now(timezone.utc) + session_lifetime,
        )
        self.records[store_id] = record
        self.operations.append(
            StorageOperation(
                "write",
                store_id,
                data=copy.deepcopy(record.data),
                expires=record.expires,
            )
        )

    def _delete_session(self, store_id: str) -> None:
        existed = store_id in self.records
        record = self.records.pop(store_id, None)
        self.operations.append(
            StorageOperation(
                "delete",
                store_id,
                data=copy.deepcopy(record.data) if record else None,
                expires=record.expires if record else None,
                existed=existed,
            )
        )

    def operations_of(self, action: str) -> list[StorageOperation]:
        return [op for op in self.operations if op.action == action]

    def record_for_sid(self, sid: str) -> StorageRecord | None:
        return self.records.get(f"{self.key_prefix}{sid}")


@dataclass
class Harness:
    app: Flask
    interface: RecordingSessionInterface
    clock: FrozenClock
    clients: list[Any] = field(default_factory=list)

    def new_client(self):
        client = self.app.test_client()
        self.clients.append(client)
        return client


def build_app(
    clock: FrozenClock, *, refresh_each_request: bool = False
) -> RecordingSessionInterface:
    app = Flask("test_session_lifecycle")
    app.config.update(
        SESSION_COOKIE_NAME=SESSION_COOKIE,
        SESSION_PERMANENT=True,
        SESSION_REFRESH_EACH_REQUEST=refresh_each_request,
        PERMANENT_SESSION_LIFETIME=SESSION_LIFETIME,
        TESTING=True,
    )
    interface = RecordingSessionInterface(app, clock)
    app.session_interface = interface

    def summary(state: str) -> flask.Response:
        return flask.jsonify(
            state=state,
            user=flask.session.get("user"),
            permissions=flask.session.get("permissions"),
            modified=flask.session.modified,
        )

    @app.get("/ping")
    def ping():
        # Deliberately does not touch flask.session at all.
        return "pong"

    @app.get("/permissions")
    def permissions():
        return summary("read")

    @app.post("/login")
    def login():
        payload = flask.request.get_json()
        flask.session["user"] = payload["user"]
        flask.session["permissions"] = payload["permissions"]
        return summary("login")

    @app.post("/permissions/narrow")
    def narrow_silently():
        # Mutating a nested dict/list does not notify the session wrapper.
        perms = flask.session["permissions"]
        perms["admin"] = False
        perms["reports"] = [scope for scope in perms["reports"] if scope == "view"]
        return summary("narrowed-silently")

    @app.post("/permissions/narrow-and-commit")
    def narrow_and_commit():
        perms = flask.session["permissions"]
        perms["admin"] = False
        perms["reports"] = [scope for scope in perms["reports"] if scope == "view"]
        # Reassigning the key notifies the session wrapper; setting
        # ``flask.session.modified = True`` is the documented equivalent.
        flask.session["permissions"] = perms
        return summary("narrowed-and-committed")

    @app.post("/logout")
    def logout():
        flask.session.clear()
        return flask.jsonify(
            state="logged-out",
            remaining_keys=sorted(flask.session.keys()),
            modified=flask.session.modified,
        )

    return interface


@pytest.fixture
def clock() -> FrozenClock:
    return FrozenClock(datetime(2026, 1, 1, tzinfo=timezone.utc))


@pytest.fixture
def make_harness(clock: FrozenClock, monkeypatch: pytest.MonkeyPatch):
    # Flask's SessionInterface.get_expiration_time() reads datetime directly from
    # flask.sessions, so patch it there to control the cookie expiry.
    monkeypatch.setattr(flask.sessions, "datetime", frozen_datetime_type(clock))

    def factory(*, refresh_each_request: bool = False) -> Harness:
        interface = build_app(clock, refresh_each_request=refresh_each_request)
        return Harness(interface.app, interface, clock)

    return factory


def cookie_update(response, name: str = SESSION_COOKIE) -> CookieUpdate | None:
    for header in response.headers.getlist("Set-Cookie"):
        parsed = SimpleCookie()
        parsed.load(header)
        if name not in parsed:
            continue
        morsel = parsed[name]
        expires = parse_date(morsel["expires"]) if morsel["expires"] else None
        max_age = int(morsel["max-age"]) if morsel["max-age"] else None
        return CookieUpdate(morsel.value, expires, max_age, header)
    return None


def body(response) -> dict[str, Any]:
    return response.get_json()


def login(client, *, user: str, permissions: dict[str, Any]):
    response = client.post("/login", json={"user": user, "permissions": permissions})
    assert response.status_code == 200
    sid = client.get_cookie(SESSION_COOKIE).value
    return response, sid


def test_request_without_session_has_no_cookie_or_storage_side_effects(
    make_harness,
):
    harness = make_harness(refresh_each_request=True)
    client = harness.new_client()

    response = client.get("/ping")

    assert response.status_code == 200
    assert response.data == b"pong"
    assert "Vary" not in response.headers
    assert response.headers.getlist("Set-Cookie") == []
    assert client.get_cookie(SESSION_COOKIE) is None
    assert harness.interface.operations == []
    assert harness.interface.records == {}


def test_unnotified_nested_mutation_does_not_reach_storage_or_next_request(
    make_harness,
):
    harness = make_harness(refresh_each_request=False)
    client = harness.new_client()
    original = {"admin": True, "reports": ["view", "export"]}
    _, sid = login(client, user="alice", permissions=original)
    stored_before = harness.interface.record_for_sid(sid)
    assert stored_before is not None
    assert stored_before.data["permissions"] == original

    harness.interface.operations.clear()
    response = client.post("/permissions/narrow")

    # The business view reports the narrowed permissions because it sees the
    # mutated in-memory nested dict, but it did not notify the session wrapper.
    assert response.status_code == 200
    assert body(response)["permissions"] == {"admin": False, "reports": ["view"]}
    assert body(response)["modified"] is False
    assert cookie_update(response) is None
    assert harness.interface.operations_of("write") == []
    assert harness.interface.operations_of("delete") == []

    stored_after = harness.interface.record_for_sid(sid)
    assert stored_after == stored_before
    assert stored_after.data["permissions"] == original

    # Replaying the cookie opens the session from storage: the mutation is lost.
    harness.interface.operations.clear()
    follow_up = client.get("/permissions")
    assert body(follow_up)["permissions"] == original
    assert cookie_update(follow_up) is None
    assert harness.interface.operations_of("write") == []
    assert harness.interface.record_for_sid(sid) == stored_before


def test_explicit_commit_writes_changed_payload_and_next_request_opens_it(
    make_harness,
):
    harness = make_harness(refresh_each_request=False)
    client = harness.new_client()
    original = {"admin": True, "reports": ["view", "export"]}
    narrowed = {"admin": False, "reports": ["view"]}
    _, sid = login(client, user="alice", permissions=original)

    harness.clock.advance(timedelta(hours=1))
    expected_expiry = harness.clock.current + SESSION_LIFETIME
    harness.interface.operations.clear()
    response = client.post("/permissions/narrow-and-commit")

    assert response.status_code == 200
    assert body(response)["permissions"] == narrowed
    assert body(response)["modified"] is True

    writes = harness.interface.operations_of("write")
    assert len(writes) == 1
    assert writes[0].data["permissions"] == narrowed
    assert writes[0].expires == expected_expiry

    cookie = cookie_update(response)
    assert cookie is not None
    assert not cookie.deletes_cookie
    assert cookie.value == sid
    assert cookie.expires == expected_expiry

    stored = harness.interface.record_for_sid(sid)
    assert stored is not None
    assert stored.data["permissions"] == narrowed
    assert stored.expires == expected_expiry

    harness.interface.operations.clear()
    opened = client.get("/permissions")
    assert body(opened)["permissions"] == narrowed
    assert harness.interface.operations_of("read") == [
        StorageOperation(
            "read",
            f"session:{sid}",
            data=stored.data,
            expires=stored.expires,
            existed=True,
        )
    ]
    assert harness.interface.record_for_sid(sid) == stored


def test_logout_clears_storage_and_deletes_cookie_then_next_open_is_anonymous(
    make_harness,
):
    harness = make_harness(refresh_each_request=False)
    client = harness.new_client()
    permissions = {"admin": True, "reports": ["view"]}
    _, sid = login(client, user="alice", permissions=permissions)
    before = harness.interface.record_for_sid(sid)
    assert before is not None

    harness.clock.advance(timedelta(days=2))
    harness.interface.operations.clear()
    response = client.post("/logout")

    assert response.status_code == 200
    assert body(response)["remaining_keys"] == ["_permanent"]
    assert body(response)["modified"] is True

    deletes = harness.interface.operations_of("delete")
    assert len(deletes) == 1
    assert deletes[0].store_id == f"session:{sid}"
    assert deletes[0].existed is True
    assert deletes[0].data == before.data
    assert harness.interface.operations_of("write") == []
    assert harness.interface.record_for_sid(sid) is None

    cookie = cookie_update(response)
    assert cookie is not None
    assert cookie.deletes_cookie
    assert client.get_cookie(SESSION_COOKIE) is None

    # A stale replay of the sid must not resurrect data from storage.
    harness.interface.operations.clear()
    opened = client.get("/permissions")
    assert body(opened)["user"] is None
    assert body(opened)["permissions"] is None
    assert harness.interface.operations_of("write") == []
    assert harness.interface.record_for_sid(sid) is None


def test_read_only_request_refreshes_expiry_without_changing_content(
    make_harness,
):
    harness = make_harness(refresh_each_request=True)
    client = harness.new_client()
    permissions = {"admin": True, "reports": ["view", "export"]}
    _, sid = login(client, user="alice", permissions=permissions)
    initial = harness.interface.record_for_sid(sid)
    assert initial is not None
    initial_cookie = client.get_cookie(SESSION_COOKIE)
    assert initial_cookie is not None

    harness.clock.advance(timedelta(days=10))
    refreshed_expiry = harness.clock.current + SESSION_LIFETIME
    harness.interface.operations.clear()
    response = client.get("/permissions")

    assert response.status_code == 200
    assert body(response)["modified"] is False
    assert body(response)["permissions"] == permissions

    writes = harness.interface.operations_of("write")
    assert len(writes) == 1
    assert writes == [
        StorageOperation(
            "write",
            f"session:{sid}",
            data=initial.data,
            expires=refreshed_expiry,
        )
    ]

    stored = harness.interface.record_for_sid(sid)
    assert stored is not None
    assert stored.data == initial.data  # content was not changed
    assert stored.expires == refreshed_expiry  # only the deadline moved
    assert stored.expires > initial.expires

    cookie = cookie_update(response)
    assert cookie is not None
    assert not cookie.deletes_cookie
    assert cookie.value == sid
    assert cookie.expires == refreshed_expiry

    opened = client.get("/permissions")
    assert body(opened)["permissions"] == permissions
    assert harness.interface.record_for_sid(sid).data == initial.data


def test_two_clients_keep_independent_permissions_and_expiries(make_harness):
    harness = make_harness(refresh_each_request=False)

    # Client A: read, then explicitly commit a narrower permission set at the
    # same instant, so its original expiry is preserved.
    alice_client = harness.new_client()
    alice_original = {"admin": True, "reports": ["view", "export"]}
    alice_narrowed = {"admin": False, "reports": ["view"]}
    _, alice_sid = login(alice_client, user="alice", permissions=alice_original)
    alice_login_record = harness.interface.record_for_sid(alice_sid)
    assert alice_login_record is not None
    alice_original_expiry = alice_login_record.expires
    alice_read = alice_client.get("/permissions")
    assert body(alice_read)["permissions"] == alice_original

    commit = alice_client.post("/permissions/narrow-and-commit")
    assert body(commit)["permissions"] == alice_narrowed
    alice_record = harness.interface.record_for_sid(alice_sid)
    assert alice_record is not None
    assert alice_record.data["permissions"] == alice_narrowed
    alice_expiry = alice_record.expires
    # The commit happened at the same instant as login, so the original
    # deadline is preserved rather than extended.
    assert alice_expiry == alice_original_expiry
    assert cookie_update(commit).expires == alice_original_expiry

    # Client B logs in a day later with different permissions and its own
    # expiration deadline.
    harness.clock.advance(timedelta(days=1))
    bob_client = harness.new_client()
    bob_permissions = {"admin": False, "reports": ["view"]}
    _, bob_sid = login(bob_client, user="bob", permissions=bob_permissions)
    bob_record = harness.interface.record_for_sid(bob_sid)
    assert bob_record is not None
    bob_expiry = bob_record.expires
    assert bob_expiry == harness.clock.current + SESSION_LIFETIME
    assert bob_expiry > alice_expiry
    assert bob_sid != alice_sid

    # A comes back one second before its original deadline and still opens the
    # narrowed session without touching storage (refresh is disabled).
    harness.clock.current = alice_expiry - timedelta(seconds=1)
    harness.interface.operations.clear()
    alice_late = alice_client.get("/permissions")
    assert alice_late.status_code == 200
    assert body(alice_late)["permissions"] == alice_narrowed
    assert cookie_update(alice_late) is None
    assert harness.interface.operations == [
        StorageOperation(
            "read",
            f"session:{alice_sid}",
            data=alice_record.data,
            expires=alice_expiry,
            existed=True,
        )
    ]

    # A logs out: storage deletion and cookie deletion happen for A only.
    alice_before_logout = harness.interface.record_for_sid(alice_sid)
    logout = alice_client.post("/logout")
    assert logout.status_code == 200
    alice_deletes = [
        op
        for op in harness.interface.operations_of("delete")
        if op.store_id == f"session:{alice_sid}"
    ]
    assert len(alice_deletes) == 1
    assert alice_deletes[0].existed is True
    assert alice_deletes[0].data == alice_before_logout.data
    assert harness.interface.record_for_sid(alice_sid) is None
    assert cookie_update(logout).deletes_cookie
    assert alice_client.get_cookie(SESSION_COOKIE) is None

    # B is unaffected: same SID, same permissions, same storage deadline, and
    # the same cookie expiry it received at login.
    assert harness.interface.record_for_sid(bob_sid) == bob_record
    assert bob_record.data["user"] == "bob"
    assert bob_record.data["permissions"] == bob_permissions
    assert bob_record.expires == bob_expiry
    bob_cookie = bob_client.get_cookie(SESSION_COOKIE)
    assert bob_cookie is not None
    assert bob_cookie.value == bob_sid
    assert bob_cookie.expires == bob_expiry

    harness.interface.operations.clear()
    bob_read = bob_client.get("/permissions")
    assert bob_read.status_code == 200
    assert body(bob_read) == {
        "state": "read",
        "user": "bob",
        "permissions": bob_permissions,
        "modified": False,
    }
    assert harness.interface.operations_of("write") == []
    assert harness.interface.operations_of("delete") == []
    assert harness.interface.record_for_sid(bob_sid) == bob_record

    # A stale A cookie cannot open a session after logout: storage is queried,
    # answers "missing", and the view starts anonymous.
    stale = harness.new_client()
    stale.set_cookie(SESSION_COOKIE, alice_sid)
    harness.interface.operations.clear()
    reopened = stale.get("/permissions")
    assert body(reopened)["user"] is None
    assert body(reopened)["permissions"] is None
    assert harness.interface.operations == [
        StorageOperation("read", f"session:{alice_sid}", existed=False)
    ]
    assert harness.interface.record_for_sid(alice_sid) is None
    # The stale cookie is left in place (there is nothing to delete), but the
    # response neither renews it nor brings the deleted session back.
    assert cookie_update(reopened) is None
    assert stale.get_cookie(SESSION_COOKIE).value == alice_sid
    again = stale.get("/permissions")
    assert body(again)["user"] is None
    assert cookie_update(again) is None
    assert harness.interface.record_for_sid(alice_sid) is None
