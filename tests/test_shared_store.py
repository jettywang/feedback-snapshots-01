"""Acceptance checks for several Flask apps sharing one session store.

These scenarios mirror an operations review: three local apps are wired to one
in-memory cachelib store, and the tests reconcile what each app loaded from its
configuration against the key that is actually written to storage.
"""

import warnings

import flask
import pytest
from cachelib import SimpleCache
from flask_session import Session
from itsdangerous import BadSignature


def build_app(
    name,
    store,
    *,
    key_prefix="session:",
    use_signer=False,
    secret_key="shared-secret",
    cookie_name="session",
    serialization_format="json",
):
    """Create a normal Flask app that keeps its sessions in ``store``."""
    app = flask.Flask(name)
    app.config.update(
        SECRET_KEY=secret_key,
        SESSION_TYPE="cachelib",
        SESSION_CACHELIB=store,
        SESSION_KEY_PREFIX=key_prefix,
        SESSION_USE_SIGNER=use_signer,
        SESSION_COOKIE_NAME=cookie_name,
        SESSION_SERIALIZATION_FORMAT=serialization_format,
        SESSION_PERMANENT=False,
    )

    @app.route("/login/<identity>")
    def login(identity):
        flask.session["identity"] = identity
        return identity

    @app.route("/whoami")
    def whoami():
        return flask.session.get("identity", "anonymous")

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        Session(app)
    return app


def set_identity(app, identity):
    """Log in through the Flask test client, returning the session cookie."""
    response = app.test_client().get(f"/login/{identity}")
    assert response.status_code == 200
    for header in response.headers.getlist("Set-Cookie"):
        if header.startswith(app.config["SESSION_COOKIE_NAME"] + "="):
            return header.split(";", 1)[0].split("=", 1)[1]
    raise AssertionError("session cookie was not set")


def whoami(app, cookie):
    """Read the identity through a normal request carrying ``cookie``."""
    client = app.test_client()
    client.set_cookie(app.config["SESSION_COOKIE_NAME"], cookie, domain="localhost")
    response = client.get("/whoami")
    assert response.status_code == 200
    return response.get_data(as_text=True)


def stored_keys(store):
    """Return every key cachelib currently holds in the in-memory store."""
    if hasattr(store, "_cache"):
        return sorted(store._cache)
    return sorted(store.get_dict())


def cookie_sid(app, cookie):
    """Recover the session id from a cookie, verifying the signature if needed."""
    if app.session_interface.use_signer:
        return app.session_interface._unsign(app, cookie)
    return cookie


class RecordingStore(SimpleCache):
    """A ``SimpleCache`` that records the keys reached by the session code."""

    def __init__(self):
        super().__init__()
        self.operations = []

    def get(self, key):
        found = super().get(key)
        self.operations.append(("get", key, found is not None))
        return found

    def set(self, key, value, timeout=None):
        result = super().set(key, value, timeout=timeout)
        self.operations.append(("set", key, True))
        return result

    def delete(self, key):
        result = super().delete(key)
        self.operations.append(("delete", key, result))
        return result


@pytest.fixture
def store():
    return RecordingStore()


def test_loaded_options_reconcile_with_the_stored_key(store):
    """The app's prefix/signer options and the written key must match."""
    prefix = "team-a:"
    app = build_app("app-a", store, key_prefix=prefix, use_signer=True)

    cookie = set_identity(app, "alice")
    sid = cookie_sid(app, cookie)
    expected_key = prefix + sid

    assert app.config["SESSION_KEY_PREFIX"] == prefix
    assert app.config["SESSION_USE_SIGNER"] is True
    assert app.session_interface.key_prefix == prefix
    assert app.session_interface.use_signer is True
    assert app.session_interface._get_store_id(sid) == expected_key
    assert stored_keys(store) == [expected_key]
    assert store.get(expected_key)["identity"] == "alice"

    # A signed cookie carries the sid plus a signature, not the storage key.
    assert cookie != sid
    assert not cookie.startswith(prefix)


def test_three_apps_one_store_two_share_and_one_stays_isolated(store):
    """Apps A and B share a prefix; app C has its own prefix on the same store."""
    app_a = build_app("trio-a", store, key_prefix="trio:")
    app_b = build_app("trio-b", store, key_prefix="trio:")
    app_c = build_app("trio-c", store, key_prefix="trio-isolated:")

    cookie = set_identity(app_a, "alice")
    key = "trio:" + cookie_sid(app_a, cookie)

    assert whoami(app_b, cookie) == "alice"
    assert whoami(app_c, cookie) == "anonymous"
    assert stored_keys(store) == [key]

    set_identity(app_c, "carol")
    c_key = next(k for k in stored_keys(store) if k.startswith("trio-isolated:"))
    assert store.get(c_key)["identity"] == "carol"
    assert key in stored_keys(store)
    assert len(stored_keys(store)) == 2


def test_approved_pair_shares_when_signing_is_off(store):
    """Two apps on one prefix read the same identity when signing is off."""
    app_a = build_app("share-a", store, key_prefix="shared:")
    app_b = build_app("share-b", store, key_prefix="shared:", secret_key="other")

    cookie = set_identity(app_a, "alice")
    key = "shared:" + cookie_sid(app_a, cookie)

    assert whoami(app_b, cookie) == "alice"
    assert stored_keys(store) == [key]
    assert store.get(key)["identity"] == "alice"
    assert ("get", key, True) in store.operations
    assert any(op == "set" and op_key == key for op, op_key, *_ in store.operations)


def test_approved_pair_shares_when_signed_with_matching_secret(store):
    """Signing still permits sharing when every app uses the same secret."""
    app_a = build_app(
        "signed-a", store, key_prefix="signed:", use_signer=True, secret_key="same"
    )
    app_b = build_app(
        "signed-b", store, key_prefix="signed:", use_signer=True, secret_key="same"
    )

    cookie = set_identity(app_a, "alice")
    sid = cookie_sid(app_a, cookie)

    assert whoami(app_b, cookie) == "alice"
    assert stored_keys(store) == ["signed:" + sid]


def test_different_prefix_keeps_each_apps_identity_separate(store):
    """A different prefix makes the same cookie unresolvable for the other app."""
    app_a = build_app("prefix-a", store, key_prefix="a:")
    app_b = build_app("prefix-b", store, key_prefix="b:")

    cookie = set_identity(app_a, "alice")

    assert whoami(app_a, cookie) == "alice"
    assert whoami(app_b, cookie) == "anonymous"

    set_identity(app_b, "bob")
    a_key = "a:" + cookie_sid(app_a, cookie)
    b_keys = [key for key in stored_keys(store) if key.startswith("b:")]
    assert len(b_keys) == 1
    assert store.get(b_keys[0])["identity"] == "bob"
    assert sorted([a_key, b_keys[0]]) == stored_keys(store)


def test_different_signing_secret_is_an_unexpected_conflict(store):
    """Same prefix but a different secret fails signature verification."""
    app_a = build_app(
        "conflict-a", store, key_prefix="conflict:", use_signer=True, secret_key="a"
    )
    app_b = build_app(
        "conflict-b", store, key_prefix="conflict:", use_signer=True, secret_key="b"
    )

    cookie = set_identity(app_a, "alice")

    store.operations.clear()
    assert whoami(app_b, cookie) == "anonymous"
    # A bad signature never reaches storage: no lookup under the prefix.
    assert store.operations == []
    with pytest.raises(BadSignature):
        app_b.session_interface._unsign(app_b, cookie)
    # The original identity is still readable by the app that wrote it.
    assert whoami(app_a, cookie) == "alice"


def test_mismatched_signer_setting_is_an_unexpected_conflict(store):
    """One app signs and the other does not; a shared prefix is not enough."""
    app_a = build_app("mixed-a", store, key_prefix="mixed:", use_signer=False)
    app_b = build_app("mixed-b", store, key_prefix="mixed:", use_signer=True)

    cookie = set_identity(app_a, "alice")

    store.operations.clear()
    assert whoami(app_b, cookie) == "anonymous"
    assert store.operations == []
    with pytest.raises(BadSignature):
        app_b.session_interface._unsign(app_b, cookie)


def test_planned_sharing_keeps_serialization_compatibility(store):
    """A planned share reads sessions written as either json or msgpack."""
    app_json = build_app(
        "json-app", store, key_prefix="fmt:", serialization_format="json"
    )
    app_msgpack = build_app(
        "msgpack-app", store, key_prefix="fmt:", serialization_format="msgpack"
    )

    cookie = set_identity(app_json, "alice")
    assert whoami(app_msgpack, cookie) == "alice"

    cookie = set_identity(app_msgpack, "bob")
    assert whoami(app_json, cookie) == "bob"


def test_cookie_name_bounds_the_identity_even_with_the_same_prefix(store):
    """Cookie names differ, so a cookie is not even presented the same way."""
    app_a = build_app("cookie-a", store, key_prefix="ck:", cookie_name="session_a")
    app_b = build_app("cookie-b", store, key_prefix="ck:", cookie_name="session_b")

    cookie = set_identity(app_a, "alice")
    client = app_b.test_client()
    client.set_cookie("session_a", cookie, domain="localhost")

    assert client.get("/whoami").get_data(as_text=True) == "anonymous"
    # A normal app B login lands under B's own cookie name and prefix.
    set_identity(app_b, "bob")
    assert all(key.startswith("ck:") for key in stored_keys(store))
