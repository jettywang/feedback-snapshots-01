"""Print storage keys and request results for apps sharing one session store.

Run from the repository root:

    .venv/bin/python .feedback/verify_shared_sessions.py

The main scenario wires three local apps to one in-memory cachelib store:
A and B are approved to share, C keeps its own identity. Conflict probes then
show which setting breaks an otherwise matching pair. Every line comes from a
normal Flask request through ``app.test_client``.
"""

import warnings

import flask
from cachelib import SimpleCache
from flask_session import Session

warnings.simplefilter("ignore", DeprecationWarning)


class RecordingStore(SimpleCache):
    """A ``SimpleCache`` that keeps the keys the session code actually used."""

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


STORE = RecordingStore()


def build_app(name, *, prefix, signer, secret, cookie="session", fmt="json"):
    app = flask.Flask(name)
    app.config.update(
        SECRET_KEY=secret,
        SESSION_TYPE="cachelib",
        SESSION_CACHELIB=STORE,
        SESSION_KEY_PREFIX=prefix,
        SESSION_USE_SIGNER=signer,
        SESSION_COOKIE_NAME=cookie,
        SESSION_SERIALIZATION_FORMAT=fmt,
        SESSION_PERMANENT=False,
    )

    @app.route("/login/<identity>")
    def login(identity):
        flask.session["identity"] = identity
        return f"login {identity}"

    @app.route("/whoami")
    def whoami():
        return flask.session.get("identity", "anonymous")

    Session(app)
    return app


def request(app, path, cookie=None):
    client = app.test_client()
    if cookie is not None:
        client.set_cookie(app.config["SESSION_COOKIE_NAME"], cookie, domain="localhost")
    response = client.get(path)
    return response.status_code, response.get_data(as_text=True)


def session_cookie(app, identity):
    response = app.test_client().get(f"/login/{identity}")
    for header in response.headers.getlist("Set-Cookie"):
        name = app.config["SESSION_COOKIE_NAME"] + "="
        if header.startswith(name):
            return header.split(";", 1)[0].split("=", 1)[1]
    raise SystemExit("no session cookie was set")


def sid_of(app, cookie):
    if app.session_interface.use_signer:
        return app.session_interface._unsign(app, cookie)
    return cookie


def signature_verdict(app, cookie):
    if not app.session_interface.use_signer:
        return "not checked (SESSION_USE_SIGNER is off)"
    try:
        app.session_interface._unsign(app, cookie)
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"
    return "valid"


def keys():
    return sorted(STORE._cache)


def report(title, app, *, cookie=None, path="/whoami"):
    STORE.operations.clear()
    status, body = request(app, path, cookie)
    print(f"  {title}: {path!r} -> {status} {body!r}")
    if cookie is not None:
        print(f"    cookie presented   -> {cookie[:24]}...")
        print(f"    loaded key_prefix  -> {app.session_interface.key_prefix!r}")
        print(f"    loaded use_signer  -> {app.session_interface.use_signer}")
        print(f"    signature verdict  -> {signature_verdict(app, cookie)}")
        try:
            sid = sid_of(app, cookie)
        except Exception:
            print("    decoded sid        -> unavailable (signature mismatch)")
            print("    storage key probed -> not reached")
        else:
            print(f"    decoded sid        -> {sid[:24]}...")
            store_key = app.session_interface._get_store_id(sid)
            print(f"    storage key probed -> {store_key!r}")
    print(f"    actual store ops   -> {STORE.operations}")
    print(f"    store keys now     -> {keys()}")


def conflict_probe(title, writer, reader, cookie, setting):
    print(f"\n== {title} ==")
    print(f"  {writer.name} login writer -> cookie {cookie[:24]}...")
    STORE.operations.clear()
    status, body = request(reader, "/whoami", cookie)
    print(f"  {reader.name} reads writer cookie: {status} {body!r}")
    print(f"    signature verdict  -> {signature_verdict(reader, cookie)}")
    print(f"    actual store ops   -> {STORE.operations}")
    print(f"    setting to check   -> {setting}")


def main():
    print("== three apps, one store: A and B share, C is independent ==")
    app_a = build_app("app-a", prefix="team:", signer=False, secret="secret-a")
    app_b = build_app("app-b", prefix="team:", signer=False, secret="secret-b")
    app_c = build_app("app-c", prefix="team-isolated:", signer=False, secret="secret-c")

    cookie = session_cookie(app_a, "alice")
    print(f"  app-a login alice  -> cookie {cookie[:24]}...")
    report("app-b reads app-a", app_b, cookie=cookie)
    print(f"    stored value at key -> {STORE.get('team:' + sid_of(app_a, cookie))}")
    report("app-c reads app-a", app_c, cookie=cookie)
    cookie_c = session_cookie(app_c, "carol")
    report("app-c reads own", app_c, cookie=cookie_c)

    print("\n== second approved group: same prefix and same signing secret ==")
    app_d = build_app("signed-d", prefix="signed:", signer=True, secret="same")
    app_e = build_app("signed-e", prefix="signed:", signer=True, secret="same")
    cookie_de = session_cookie(app_d, "dana")
    report("signed-e reads signed-d", app_e, cookie=cookie_de)

    conflict_probe(
        "unexpected conflict: same prefix, different signing secret",
        build_app("conflict-w", prefix="conflict:", signer=True, secret="w"),
        build_app("conflict-r", prefix="conflict:", signer=True, secret="r"),
        session_cookie(
            build_app("conflict-w2", prefix="conflict:", signer=True, secret="w"),
            "xavier",
        ),
        "SECRET_KEY (writer and reader differ)",
    )

    unsigned = build_app("mixed-u", prefix="mixed:", signer=False, secret="m")
    signed = build_app("mixed-s", prefix="mixed:", signer=True, secret="m")
    conflict_probe(
        "unexpected conflict: same prefix, one side signs",
        unsigned,
        signed,
        session_cookie(unsigned, "uma"),
        "SESSION_USE_SIGNER (writer off, reader on)",
    )


if __name__ == "__main__":
    main()
