Signed session identifier rotation
==================================

Flask-Session can sign the session identifier stored in the cookie.  When
``SESSION_USE_SIGNER`` is enabled the signing keys can be rotated without
logging everyone out at once.

Only the current key is used to write new signatures.  Older keys are kept
for verification during a transition window.  When the window ends, cookies
signed by that key are rejected and the client is asked to authenticate
again.

Configuration
-------------

.. code-block:: python

    from datetime import datetime, timedelta, timezone
    from flask_session.signing import SigningKey

    app.config["SESSION_USE_SIGNER"] = True
    app.config["SESSION_SIGNING_KEYS"] = [
        SigningKey(
            "old-key-material",
            key_id="2026-10",
            expires_at=datetime(2026, 12, 1, tzinfo=timezone.utc),
        ),
        SigningKey(
            "new-key-material",
            key_id="2026-11",
            not_before=datetime(2026, 11, 20, tzinfo=timezone.utc),
        ),
    ]

Keys are ordered oldest to newest.  The newest key whose window is open is
the current key, so append the new key instead of replacing the old one.
Each entry accepts:

- ``key``: the secret used by ``itsdangerous.Signer``.
- ``key_id``: an optional stable label for diagnostics and logging.
- ``not_before``: the key may not be used before this time.
- ``expires_at``: the transition window ends at this time.

Timestamps may be ``datetime`` objects, dates, ISO-8601 strings, or POSIX
timestamps.  Naive values are treated as UTC.  Plain secret strings are also
accepted when no window or label is needed.

If ``SESSION_SIGNING_KEYS`` is not set, Flask's ``SECRET_KEY`` and
``SECRET_KEY_FALLBACKS`` are used: fallbacks are verified as older keys and
``SECRET_KEY`` writes new signatures.

Behaviour
---------

- A cookie signed by an older key inside its window is accepted and the
  response re-signs the identifier with the current key.
- Re-signing on a request that does not change session data keeps the
  original session deadline; storage expiry is not extended.
- A request that changes session data refreshes storage and the cookie
  deadline as usual.
- After a key's window ends, cookies signed by that key are not accepted.
  The session reports ``reauth_required = True`` with
  ``reauth_reason = "signing_key_expired"`` and the stale cookie is cleared.
- Removing a key from the list makes signatures made with it fail
  verification; ``reauth_reason`` is then ``"invalid_signature"``.

Checking in the application
---------------------------

.. code-block:: python

    @app.route("/whoami")
    def whoami():
        if session.reauth_required:
            return {"authenticated": False, "reason": session.reauth_reason}, 401
        return {"authenticated": True, "user": session.get("user")}

``session.signature_status`` is ``"current"`` or ``"legacy"`` for a signed
identifier that was accepted, and the value of the rejected state
(``"expired"``, ``"not_yet_valid"`` or ``"unknown"``) otherwise.
``session.signing_key_id`` names the key that signed the presented cookie.

Deterministic clocks
--------------------

``SESSION_SIGNING_CLOCK`` may be set to a callable returning a ``datetime``
(for example in tests) for deterministic window checks.  By default the
current UTC time is used.

See :class:`flask_session.signing.SigningKey` for the key object.
