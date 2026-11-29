import secrets
import warnings
from abc import ABC, abstractmethod
from contextlib import suppress
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie

try:
    import cPickle as pickle
except ImportError:
    import pickle

import random
from datetime import timedelta as TimeDelta
from typing import Any, Dict, Optional

import msgspec
from flask import Flask, Request, Response
from flask.sessions import SessionInterface as FlaskSessionInterface
from flask.sessions import SessionMixin
from itsdangerous import BadSignature, Signer
from werkzeug.datastructures import CallbackDict

from ._utils import retry_query
from .defaults import Defaults
from .signing import (
    CURRENT,
    EXPIRED,
    LEGACY,
    NOT_YET_VALID,
    REAUTH_EXPIRED,
    REAUTH_INVALID,
    REAUTH_NOT_YET_VALID,
    UNKNOWN,
    SignatureCheck,
    SigningKeyRing,
    build_signing_key_ring,
    normalise_timestamp,
)


#: Internal key used to persist the session deadline alongside the data.
#: Browsers do not send ``Expires`` back, so the deadline has to live in
#: storage for read-only requests to be able to re-sign without extending it.
SESSION_EXPIRY_KEY = "_flask_session_expires_at"


def _get_cookie_expiry(request: Request, cookie_name: str) -> Optional[datetime]:
    """Read the expiry originally sent with the session cookie.

    Re-signing must not extend a session that only changed keys, so the
    previous cookie deadline is carried over instead of recomputed.
    """

    raw_cookie = request.headers.get("Cookie")
    if not raw_cookie:
        return None

    jar = SimpleCookie()
    try:
        jar.load(raw_cookie)
    except Exception:
        return None

    morsel = jar.get(cookie_name)
    if morsel is None or not morsel["expires"]:
        return None

    try:
        parsed = parsedate_to_datetime(morsel["expires"])
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class ServerSideSession(CallbackDict, SessionMixin):
    """Baseclass for server-side based sessions. This can be accessed through ``flask.session``.

    .. attribute:: sid

    Session id, internally we use :func:`secrets.token_urlsafe` to generate one
    session id.

    .. attribute:: modified

    When data is changed, this is set to ``True``. Only the session dictionary
    itself is tracked; if the session contains mutable data (for example a nested
    dict) then this must be set to ``True`` manually when modifying that data. The
    session cookie will only be written to the response if this is ``True``.

    .. attribute:: accessed

    When data is read (or attempted read) or written, this is set to ``True``. Used by
    :class:`.ServerSideSessionInterface` to add a ``Vary: Cookie``
    header, which allows caching proxies to cache different pages for
    different users.

    Default is ``False``.

    .. attribute:: permanent

    This sets and reflects the ``'_permanent'`` key in the dict.

    Default is ``False``.

    .. attribute:: reauth_required

    ``True`` when the presented session identifier could not be accepted for
    authentication, for example because it was signed with a key whose
    rotation window has ended.  Applications should treat the request as
    anonymous and ask the user to sign in again.  ``reauth_reason`` gives a
    stable machine-readable reason (``invalid_signature``,
    ``signing_key_expired`` or ``signing_key_not_yet_valid``).

    .. attribute:: signature_status

    How the presented identifier was accepted: ``current`` when signed with
    the active key, ``legacy`` when signed with an older key still inside its
    transition window, and ``None`` for unsigned session identifiers.

    .. attribute:: signing_key_id

    The identifier of the key that last produced this session's signature.

    .. attribute:: signature_refreshed

    ``True`` when the request accepted an identifier signed with an older key
    (or an unsigned identifier while signing is enabled), so the response
    re-signs it with the current key.  At the end of the request,
    ``signing_key_id`` reflects the key used for the newly written cookie.

    .. attribute:: session_expires_at

    The original server-side session deadline.  When a request only
    re-signs the identifier, this deadline is preserved rather than extended.

    """

    def __bool__(self) -> bool:
        return bool(dict(self)) and self.keys() != {"_permanent"}

    def __init__(
        self,
        initial: Optional[Dict[str, Any]] = None,
        sid: Optional[str] = None,
        permanent: Optional[bool] = None,
    ):
        def on_update(self) -> None:
            self.modified = True
            self.accessed = True

        CallbackDict.__init__(self, initial, on_update)
        self.sid = sid
        if permanent:
            self.permanent = permanent
        self.modified = False
        self.accessed = False
        self.signature_status: Optional[str] = None
        self.session_signature_status: Optional[str] = None
        self.signing_key_id: Optional[str] = None
        self.signature_refreshed = False
        self.reauth_required = False
        self.reauth_reason: Optional[str] = None
        self.session_expires_at: Optional[datetime] = None

    def __getitem__(self, key: str) -> Any:
        self.accessed = True
        return super().__getitem__(key)

    def get(self, key: str, default: Any = None) -> Any:
        self.accessed = True
        return super().get(key, default)

    def setdefault(self, key: str, default: Any = None) -> Any:
        self.accessed = True
        return super().setdefault(key, default)

    def clear(self) -> None:
        """Clear the session except for the '_permanent' key."""
        permanent = self.get("_permanent", False)
        super().clear()
        self["_permanent"] = permanent


class Serializer(ABC):
    """Baseclass for session serialization."""

    @abstractmethod
    def dumps(self, serialized_data: bytes) -> dict:
        """Deserialize the session data."""
        raise NotImplementedError()

    @abstractmethod
    def loads(self, session: ServerSideSession) -> bytes:
        """Serialize the session data."""
        raise NotImplementedError()


class MsgSpecSerializer(Serializer):
    def __init__(self, app: Flask, format: str):
        self.app: Flask = app
        self.encoder: msgspec.msgpack.Encoder or msgspec.json.Encoder
        self.decoder: msgspec.msgpack.Decoder or msgspec.json.Decoder
        self.alternate_decoder: msgspec.msgpack.Decoder or msgspec.json.Decoder

        if format == "msgpack":
            self.encoder = msgspec.msgpack.Encoder()
            self.decoder = msgspec.msgpack.Decoder()
            self.alternate_decoder = msgspec.json.Decoder()
        elif format == "json":
            self.encoder = msgspec.json.Encoder()
            self.decoder = msgspec.json.Decoder()
            self.alternate_decoder = msgspec.msgpack.Decoder()
        else:
            raise ValueError(f"Unsupported serialization format: {format}")

    def dumps(self, data: dict) -> bytes:
        """Serialize the session data."""
        try:
            return self.encoder.encode(data)
        except Exception as e:
            self.app.logger.error(f"Failed to serialize session data: {e}")
            raise

    def loads(self, serialized_data: bytes) -> dict:
        """Deserialize the session data."""
        # TODO: Remove the pickle fallback in 1.0.0
        with suppress(msgspec.DecodeError):
            return self.decoder.decode(serialized_data)
        with suppress(msgspec.DecodeError):
            return self.alternate_decoder.decode(serialized_data)
        with suppress(pickle.UnpicklingError):
            return pickle.loads(serialized_data)
        # If all decoders fail, raise the final exception
        self.app.logger.error("Failed to deserialize session data", exc_info=True)
        raise pickle.UnpicklingError("Failed to deserialize session data")


class ServerSideSessionInterface(FlaskSessionInterface, ABC):
    """Used to open a :class:`flask.sessions.ServerSideSessionInterface` instance."""

    session_class = ServerSideSession
    serializer = None
    ttl = True

    def __init__(
        self,
        app: Flask,
        key_prefix: str = Defaults.SESSION_KEY_PREFIX,
        use_signer: bool = Defaults.SESSION_USE_SIGNER,
        permanent: bool = Defaults.SESSION_PERMANENT,
        sid_length: int = Defaults.SESSION_ID_LENGTH,
        serialization_format: str = Defaults.SESSION_SERIALIZATION_FORMAT,
        cleanup_n_requests: Optional[int] = Defaults.SESSION_CLEANUP_N_REQUESTS,
    ):
        self.app = app
        self.key_prefix = key_prefix
        self.use_signer = use_signer
        if use_signer:
            warnings.warn(
                "The 'use_signer' option is deprecated and will be removed in the next minor release. "
                "Please update your configuration accordingly or open an issue.",
                DeprecationWarning,
                stacklevel=1,
            )
        self.permanent = permanent
        self.sid_length = sid_length
        self.has_same_site_capability = hasattr(self, "get_cookie_samesite")
        self.cleanup_n_requests = cleanup_n_requests
        self.signing_keys = SigningKeyRing(())
        if use_signer and app is not None:
            self._load_signing_keys(app)

        # Cleanup settings for non-TTL databases only
        if getattr(self, "ttl", None) is False:
            if self.cleanup_n_requests:
                self.app.before_request(self._cleanup_n_requests)
            else:
                self._register_cleanup_app_command()

        # Set the serialization format
        self.serializer = MsgSpecSerializer(format=serialization_format, app=app)

    # INTERNAL METHODS

    def _generate_sid(self, session_id_length: int) -> str:
        """Generate a random session id."""
        return secrets.token_urlsafe(session_id_length)

    def _get_signing_clock(self, app: Flask) -> datetime:
        clock = app.config.get("SESSION_SIGNING_CLOCK")
        if clock is None:
            return datetime.now(timezone.utc)
        return normalise_timestamp(clock())

    def _load_signing_keys(self, app: Flask) -> None:
        """Load the configured key ring.

        Missing credentials are reported lazily when a signature is actually
        produced or verified, so importing and configuring an app still works
        while keys are being provisioned.
        """

        if not self.use_signer:
            self.signing_keys = SigningKeyRing(())
            return
        try:
            self.signing_keys = build_signing_key_ring(app)
        except KeyError:
            self.signing_keys = SigningKeyRing(())

    def _refresh_signing_keys(self, app: Flask) -> None:
        """Rebuild the key ring from configuration.

        This allows keys to be added or retired without rebuilding the app,
        for example after reloading settings at deploy time.
        """

        if self.use_signer:
            self._load_signing_keys(app)

    # TODO: Remove in 1.0.0
    def _get_signer(self, app: Flask) -> Signer:
        self._refresh_signing_keys(app)
        return self.signing_keys.current_signer(self._get_signing_clock(app))

    # TODO: Remove in 1.0.0
    def _unsign(self, app, sid: str) -> str:
        result = self._verify_signature(app, sid)
        if result.status in (CURRENT, LEGACY):
            return result.sid
        raise BadSignature("Session identifier signature is not acceptable")

    # TODO: Remove in 1.0.0
    def _sign(self, app, sid: str) -> str:
        self._refresh_signing_keys(app)
        return self.signing_keys.sign(sid, self._get_signing_clock(app))

    def _verify_signature(self, app: Flask, value: str) -> SignatureCheck:
        self._refresh_signing_keys(app)
        return self.signing_keys.verify(value, self._get_signing_clock(app))

    def sign_session_id(self, session: ServerSideSession) -> str:
        """Return the cookie value for ``session`` using the current key.

        Only the current key signs; the identifier is returned unchanged when
        session identifier signing is disabled.  This is exposed for
        applications and tests that need to inspect the value before a
        response is written.
        """

        return self._sign(self.app, session.sid) if self.use_signer else session.sid

    def _get_store_id(self, sid: str) -> str:
        return self.key_prefix + sid

    def _upsert_session_with_expiry(
        self,
        session_lifetime: TimeDelta,
        session: ServerSideSession,
        store_id: str,
        expires: datetime,
    ) -> None:
        """Persist the session together with its cookie deadline.

        The claim is added to a detached copy so the live session dictionary
        stays free of internal keys even for backends that keep a reference
        to the stored mapping.
        """

        stored = dict(session)
        stored[SESSION_EXPIRY_KEY] = expires.isoformat()
        stored_session = self.session_class(stored, sid=session.sid)
        self._upsert_session(session_lifetime, stored_session, store_id)

    def should_set_storage(self, app: Flask, session: ServerSideSession) -> bool:
        """Used by session backends to determine if session in storage
        should be set for this session cookie for this response. If the session
        has been modified, the session is set to storage. If
        the ``SESSION_REFRESH_EACH_REQUEST`` config is true, the session is
        always set to storage. In the second case, this means refreshing the
        storage expiry even if the session has not been modified.

        .. versionadded:: 0.7.0
        """

        return session.modified or app.config["SESSION_REFRESH_EACH_REQUEST"]

    # CLEANUP METHODS FOR NON TTL DATABASES

    def _register_cleanup_app_command(self):
        """
        Register a custom Flask CLI command for cleaning up expired sessions.

        Run the command with `flask session_cleanup`. Run with a cron job
        or scheduler such as Heroku Scheduler to automatically clean up expired sessions.
        """

        @self.app.cli.command("session_cleanup")
        def session_cleanup():
            with self.app.app_context():
                self._delete_expired_sessions()

    def _cleanup_n_requests(self) -> None:
        """
        Delete expired sessions on average every N requests.

        This is less desirable than using the scheduled app command cleanup as it may
        slow down some requests but may be useful for rapid development.
        """
        if self.cleanup_n_requests and random.randint(0, self.cleanup_n_requests) == 0:
            self._delete_expired_sessions()

    # SECURITY API METHODS

    def regenerate(self, session: ServerSideSession) -> None:
        """Regenerate the session id for the given session. Can be used by calling ``flask.session_interface.regenerate()``."""
        if session:
            # Remove the old session from storage
            self._delete_session(self._get_store_id(session.sid))
            # Generate a new session ID
            new_sid = self._generate_sid(self.sid_length)
            session.sid = new_sid
            # Mark the session as modified to ensure it gets saved
            session.modified = True

    # METHODS OVERRIDE FLASK SESSION INTERFACE

    def save_session(
        self, app: Flask, session: ServerSideSession, response: Response
    ) -> None:
        self.app = app

        # Get the domain and path for the cookie from the app
        domain = self.get_cookie_domain(app)
        path = self.get_cookie_path(app)
        name = self.get_cookie_name(app)

        # Generate a prefixed session id
        store_id = self._get_store_id(session.sid)

        # Add a "Vary: Cookie" header if the session was accessed at all.
        # This assumes the app is checking the session values in a request that
        # behaves differently based on those values. ie. session.get("is_authenticated")
        if session.accessed:
            response.vary.add("Cookie")

        # If the presented identifier was rejected (for example an expired
        # signing key), clear it so the client is sent through authentication
        # again instead of retrying the same stale identifier forever.  A
        # request that establishes a new session (for example a fresh login)
        # supersedes the rejected identifier.
        if session.reauth_required:
            if not session.modified:
                response.delete_cookie(key=name, domain=domain, path=path)
                response.vary.add("Cookie")
                return
            session.reauth_required = False
            session.reauth_reason = None
            session.signature_status = None

        # If the session is empty, do not save it to the database or set a cookie
        if not session:
            # If the session was deleted (empty and modified), delete the saved session  from the database and tell the client to delete the cookie
            if session.modified:
                self._delete_session(store_id)
                response.delete_cookie(key=name, domain=domain, path=path)
                response.vary.add("Cookie")
            return

        # A request that only re-signs the identifier must not extend the
        # session's lifetime.  Re-signing happens when an identifier signed by
        # an older key is accepted, or when signing was enabled for an
        # existing unsigned identifier.  Only a genuine business-state change
        # refreshes storage and the cookie deadline.
        business_modified = session.modified
        accepted_status = getattr(session, "session_signature_status", None)
        needs_resign = self.use_signer and (
            accepted_status in (LEGACY, UNKNOWN)
            or (business_modified and accepted_status is None)
        )
        if needs_resign:
            # Record the key used for the cookie about to be written.
            current_key = self.signing_keys.current(self._get_signing_clock(app))
            session.signing_key_id = current_key.key_id if current_key else None
            session.signature_refreshed = True

        if business_modified:
            expires = self.get_expiration_time(app, session)
            if expires is not None:
                session.session_expires_at = expires
                self._upsert_session_with_expiry(
                    app.permanent_session_lifetime, session, store_id, expires
                )
            else:
                self._upsert_session(app.permanent_session_lifetime, session, store_id)
        elif needs_resign:
            # Keep the deadline that came with the current cookie.  For a
            # brand new permanent session without a previous cookie there is
            # no deadline to carry over.
            expires = session.session_expires_at
            if expires is None and session.permanent:
                expires = self.get_expiration_time(app, session)
        else:
            if not self.should_set_storage(app, session):
                return
            self._upsert_session(app.permanent_session_lifetime, session, store_id)
            if not self.should_set_cookie(app, session):
                return
            expires = self.get_expiration_time(app, session)

        # Get the additional required cookie settings
        value = self._sign(app, session.sid) if self.use_signer else session.sid
        httponly = self.get_cookie_httponly(app)
        secure = self.get_cookie_secure(app)
        samesite = (
            self.get_cookie_samesite(app) if self.has_same_site_capability else None
        )

        # Set the browser cookie
        response.set_cookie(
            key=name,
            value=value,
            expires=expires,
            httponly=httponly,
            domain=domain,
            path=path,
            secure=secure,
            samesite=samesite,
        )
        response.vary.add("Cookie")

    def open_session(self, app: Flask, request: Request) -> ServerSideSession:
        self.app = app

        # Get the session ID from the cookie
        sid = request.cookies.get(app.config["SESSION_COOKIE_NAME"])

        # If there's no session ID, generate a new one
        if not sid:
            sid = self._generate_sid(self.sid_length)
            return self.session_class(sid=sid, permanent=self.permanent)

        signature_status: Optional[str] = None
        signing_key_id: Optional[str] = None

        # If the session ID is signed, verify it against every allowed key.
        # Only the current key may produce new signatures; older keys are
        # accepted while their transition window is open.
        if self.use_signer:
            result = self._verify_signature(app, sid)
            # Accept an unsigned legacy identifier only when the matching
            # stored session exists, so enabling signing does not discard it.
            if result.status == UNKNOWN:
                legacy_sid = sid
                legacy_data = self._retrieve_session_data(
                    self._get_store_id(legacy_sid)
                )
                if legacy_data is not None:
                    legacy_data = dict(legacy_data)
                    legacy_expiry = legacy_data.pop(SESSION_EXPIRY_KEY, None)
                    session = self.session_class(legacy_data, sid=legacy_sid)
                    if legacy_expiry is not None:
                        session.session_expires_at = normalise_timestamp(legacy_expiry)
                    session.session_signature_status = UNKNOWN
                    session.signature_status = UNKNOWN
                    if session.permanent:
                        session.session_expires_at = _get_cookie_expiry(
                            request, app.config["SESSION_COOKIE_NAME"]
                        )
                    return session
            if result.sid is None or result.status in (EXPIRED, NOT_YET_VALID):
                session = self.session_class(
                    sid=self._generate_sid(self.sid_length), permanent=self.permanent
                )
                session.reauth_required = True
                if result.status == EXPIRED:
                    session.reauth_reason = REAUTH_EXPIRED
                elif result.status == NOT_YET_VALID:
                    session.reauth_reason = REAUTH_NOT_YET_VALID
                else:
                    session.reauth_reason = REAUTH_INVALID
                session.signature_status = result.status
                return session
            sid = result.sid
            signature_status = result.status
            signing_key_id = result.key.key_id if result.key else None

        # Retrieve the session data from the database
        store_id = self._get_store_id(sid)
        saved_session_data = self._retrieve_session_data(store_id)

        # If the saved session exists, load the session data from the document
        if saved_session_data is not None:
            # Copy before popping: some caches return the stored mapping by
            # reference and must not lose the internal expiry claim.
            saved_session_data = dict(saved_session_data)
            saved_expiry = saved_session_data.pop(SESSION_EXPIRY_KEY, None)
            session = self.session_class(saved_session_data, sid=sid)
            if saved_expiry is not None:
                session.session_expires_at = normalise_timestamp(saved_expiry)
            session.signature_status = signature_status
            session.signing_key_id = signing_key_id
            session.signature_refreshed = signature_status == LEGACY
            session.session_signature_status = signature_status
            if session.permanent and session.session_expires_at is None:
                session.session_expires_at = _get_cookie_expiry(
                    request, app.config["SESSION_COOKIE_NAME"]
                )
            return session

        # If the saved session does not exist, create a new session
        sid = self._generate_sid(self.sid_length)
        session = self.session_class(sid=sid, permanent=self.permanent)
        session.signature_status = signature_status
        session.signing_key_id = signing_key_id
        session.signature_refreshed = signature_status == LEGACY
        session.session_signature_status = signature_status
        return session

    # METHODS TO BE IMPLEMENTED BY SUBCLASSES

    @abstractmethod
    @retry_query()  # use only when retry not supported directly by the client
    def _retrieve_session_data(self, store_id: str) -> Optional[dict]:
        """Get the saved session from the session storage."""
        raise NotImplementedError()

    @abstractmethod
    @retry_query()  # use only when retry not supported directly by the client
    def _delete_session(self, store_id: str) -> None:
        """Delete session from the session storage."""
        raise NotImplementedError()

    @abstractmethod
    @retry_query()  # use only when retry not supported directly by the client
    def _upsert_session(
        self, session_lifetime: TimeDelta, session: ServerSideSession, store_id: str
    ) -> None:
        """Update existing or create new session in the session storage.

        Implementations see the session dictionary through ``dict(session)``
        and must persist the internal ``SESSION_EXPIRY_KEY`` claim unchanged
        so read-only requests can re-sign without extending the deadline.
        """
        raise NotImplementedError()

    @retry_query()  # use only when retry not supported directly by the client
    def _delete_expired_sessions(self) -> None:
        """Delete expired sessions from the session storage. Only required for non-TTL databases."""
        pass
