"""Key-rotation behaviour for signed server-side session identifiers."""

import json
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie

import flask
import flask_session
import pytest
from cachelib import SimpleCache
from flask_session.base import SESSION_EXPIRY_KEY
from flask_session.signing import SigningKey, SigningKeyRing, parse_signing_keys

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)


def cookie_from(response):
    for header in response.headers.getlist("Set-Cookie"):
        if header.startswith("session="):
            jar = SimpleCookie()
            jar.load(header)
            return jar["session"]
    return None


def expiry(morsel):
    return parsedate_to_datetime(morsel["expires"])


@pytest.fixture
def clock():
    return {"now": NOW}


@pytest.fixture
def make_app(clock):
    def factory(signing_keys):
        app = flask.Flask(__name__)
        app.secret_key = "app-signing-secret"
        app.config.update(
            SESSION_TYPE="cachelib",
            SESSION_CACHELIB=SimpleCache(),
            SESSION_USE_SIGNER=True,
            SESSION_SIGNING_KEYS=signing_keys,
            SESSION_SIGNING_CLOCK=lambda: clock["now"],
            SESSION_PERMANENT=True,
            PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
            SESSION_SERIALIZATION_FORMAT="json",
        )
        flask_session.Session(app)

        @app.route("/login", methods=["POST"])
        def login():
            flask.session["user"] = "alice"
            flask.session.permanent = True
            return "logged in"

        @app.route("/whoami")
        def whoami():
            return flask.session.get("user", "anonymous")

        @app.route("/state")
        def state():
            session = flask.session
            return json.dumps(
                {
                    "user": session.get("user"),
                    "reauth_required": session.reauth_required,
                    "reauth_reason": session.reauth_reason,
                    "signature_status": session.signature_status,
                    "signing_key_id": session.signing_key_id,
                    "signature_refreshed": session.signature_refreshed,
                }
            )

        return app

    return factory


def verify(app, value):
    return app.session_interface._verify_signature(app, value)


def test_old_key_verifies_and_read_request_resigns_with_new_key(make_app, clock):
    old = SigningKey("old-key", key_id="old", expires_at=NOW + timedelta(days=2))
    new = SigningKey("new-key", key_id="new", not_before=NOW - timedelta(days=1))
    # Login happens before the new key is activated.
    pending_new = SigningKey(
        "new-key", key_id="new", not_before=NOW + timedelta(hours=1)
    )
    app = make_app([old, pending_new])
    client = app.test_client()

    login_response = client.post("/login")
    assert login_response.data == b"logged in"
    login_cookie = cookie_from(login_response)
    checked = verify(app, login_cookie.value)
    assert checked.sid is not None
    assert checked.key.key_id == "old"

    # Activate the new key and perform a read-only request.
    app.config["SESSION_SIGNING_KEYS"] = [old, new]
    clock["now"] = NOW + timedelta(hours=2)
    response = client.get("/state")
    state = json.loads(response.data)
    assert state["user"] == "alice"
    assert state["signature_status"] == "legacy"
    assert state["signature_refreshed"] is True

    refreshed_cookie = cookie_from(response)
    assert refreshed_cookie.value != login_cookie.value
    after = verify(app, refreshed_cookie.value)
    assert after.sid == checked.sid
    assert after.key.key_id == "new"
    assert after.status == "current"


def test_resigning_read_request_does_not_extend_storage(make_app, clock, monkeypatch):
    old = SigningKey("old-key", key_id="old", expires_at=NOW + timedelta(days=2))
    new = SigningKey("new-key", key_id="new", not_before=NOW)
    app = make_app([old])
    interface = app.session_interface
    upserts = []
    real_upsert = interface._upsert_session
    monkeypatch.setattr(
        interface,
        "_upsert_session",
        lambda lifetime, session, store_id: (
            upserts.append(store_id),
            real_upsert(lifetime, session, store_id),
        )[1],
    )
    client = app.test_client()

    login_cookie = cookie_from(client.post("/login"))
    original_expiry = expiry(login_cookie)
    upserts.clear()

    app.config["SESSION_SIGNING_KEYS"] = [old, new]
    clock["now"] = NOW + timedelta(hours=1)
    read_cookie = cookie_from(client.get("/state"))

    assert read_cookie.value != login_cookie.value
    # A read-only re-sign must not rewrite storage, which would reset TTL.
    assert upserts == []
    assert expiry(read_cookie) == original_expiry


def test_window_end_requires_reauthentication(make_app, clock):
    old = SigningKey("old-key", key_id="old", expires_at=NOW + timedelta(days=2))
    app = make_app([old])
    client = app.test_client()

    login_cookie = cookie_from(client.post("/login"))

    clock["now"] = NOW + timedelta(days=3)
    response = client.get("/state")
    state = json.loads(response.data)
    assert state["user"] is None
    assert state["reauth_required"] is True
    assert state["reauth_reason"] == "signing_key_expired"
    assert verify(app, login_cookie.value).status == "expired"

    # The stale cookie is cleared so the client stops replaying it.
    cleared = cookie_from(response)
    assert cleared["max-age"] == "0"

    # A fresh login with a valid key starts a new authenticated session.
    app.config["SESSION_SIGNING_KEYS"] = [
        old,
        SigningKey("new-key", key_id="new"),
    ]
    app.config["SESSION_SIGNING_CLOCK"] = lambda: NOW
    client.delete_cookie("session")
    fresh_cookie = cookie_from(client.post("/login"))
    assert verify(app, fresh_cookie.value).key.key_id == "new"
    assert client.get("/whoami").data == b"alice"


def test_login_uses_only_current_key_after_old_key_removed(make_app, clock):
    new = SigningKey("new-key", key_id="new")
    app = make_app([new])
    client = app.test_client()

    login_cookie = cookie_from(client.post("/login"))
    checked = verify(app, login_cookie.value)
    assert checked.key.key_id == "new"
    assert checked.status == "current"

    assert client.get("/whoami").data == b"alice"
    read_cookie = cookie_from(client.get("/state"))
    assert verify(app, read_cookie.value).status == "current"


def test_read_resign_keeps_deadline_and_business_change_recomputes(make_app, clock):
    old = SigningKey("old-key", key_id="old", expires_at=NOW + timedelta(days=2))
    app = make_app([old])
    client = app.test_client()

    login_cookie = cookie_from(client.post("/login"))
    original_expiry = expiry(login_cookie)
    app.config["SESSION_SIGNING_KEYS"] = [old, SigningKey("new-key", key_id="new")]

    # A browser does not send ``Expires`` back; the deadline is carried in
    # storage.  A read-only request re-signs using that stored deadline.
    header = f"session={login_cookie.value}"
    with app.test_request_context(headers={"Cookie": header}):
        assert flask.session.get("user") == "alice"
        opened_expiry = flask.session.session_expires_at
        response = flask.Response("ok")
        app.session_interface.save_session(app, flask.session, response)
        assert SESSION_EXPIRY_KEY not in flask.session
    assert opened_expiry is not None
    written = cookie_from(response)
    assert verify(app, written.value).status == "current"
    assert expiry(written) == original_expiry

    # A request that changes session data refreshes storage and uses a newly
    # computed deadline from the session lifetime.
    refreshed_deadline = original_expiry + timedelta(days=5)
    app.session_interface.get_expiration_time = (
        lambda app, session: refreshed_deadline
    )
    changed = cookie_from(client.post("/login"))
    assert expiry(changed) == refreshed_deadline


def test_enabling_signing_accepts_existing_unsigned_session(make_app, clock):
    app = make_app([])
    app.config["SESSION_USE_SIGNER"] = False
    flask_session.Session(app)
    client = app.test_client()

    unsigned_cookie = cookie_from(client.post("/login"))
    assert verify(app, unsigned_cookie.value).status == "unknown"

    # Flip signing on for the same storage and keys.
    app.config["SESSION_USE_SIGNER"] = True
    app.config["SESSION_SIGNING_KEYS"] = [SigningKey("new-key", key_id="new")]
    flask_session.Session(app)

    client.set_cookie(
        "session",
        unsigned_cookie.value,
        expires=datetime.now(timezone.utc) + timedelta(hours=8),
    )
    response = client.get("/whoami")
    assert response.data == b"alice"
    upgraded = cookie_from(response)
    assert verify(app, upgraded.value).status == "current"
    assert abs(
        (expiry(upgraded) - (datetime.now(timezone.utc) + timedelta(hours=8)))
    ).total_seconds() < 2


def test_signing_key_ring_rejects_unknown_signature():
    ring = SigningKeyRing([SigningKey("only-key", key_id="only")])
    result = ring.verify("not-a-signature", NOW)
    assert result.status == "unknown"
    assert result.sid is None


def test_parse_signing_keys_supports_windows_and_key_ids():
    keys = parse_signing_keys(
        [
            {"key": "old", "key_id": "old", "expires_at": "2026-12-01T00:00:00Z"},
            {"key": "new", "key_id": "new", "not_before": "2026-11-30T00:00:00Z"},
        ]
    )
    assert [key.key_id for key in keys] == ["old", "new"]
    assert keys[0].expires_at == datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert keys[1].not_before == datetime(2026, 11, 30, tzinfo=timezone.utc)
