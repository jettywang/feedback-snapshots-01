"""Stored authorization requests — validated requests referenced by a single-use ``request_uri``.

The authorization server keeps an authorization request on the server and gives
out a reference to it, a ``request_uri`` in the ``urn:ietf:params:oauth:request_uri:``
namespace (:rfc:`9126#section-2.2`). The authorization endpoint is then called with
only ``client_id`` and that ``request_uri``, so the request itself never enters the
browser URL. Each reference is bound to one client and can be used only once
(:rfc:`9126#section-4`).

Contract for producers
----------------------

Every caller of :func:`store_authorization_request` MUST store only an authorization
request that has already been validated in full for the bound ``client_id``:

* it passed the authorization-request validation the authorization endpoint runs
  (``validate_authorization_request``, i.e. oauthlib and ``OAuth2Validator``);
* it passed the checks the authorization endpoint makes itself because oauthlib
  does not: ``prompt`` is not repeated and, for an OpenID Connect request,
  ``max_age`` is neither repeated nor malformed;
* it carries no ``request`` or ``request_uri`` parameter, and no
  client-authentication parameter (``client_secret``, ``client_assertion``,
  ``client_assertion_type``);
* its parameters map each name to its last value, except ``resource``
  (:rfc:`8707`), which maps to the list of its values;
* it records how its parameters were confirmed (``source``) and, when the request
  is bound to a browser session, that session (``session_id``).

The source is evidence of how the request was confirmed, so a producer must never
infer it from the parameters: a producer that does not know how they were
confirmed (re-storing a stored request, say) passes no source and the row reads
back as :attr:`~oauth2_provider.models.AbstractStoredAuthorizationRequest.Source.UNKNOWN`.
A signed request object is recorded as ``request_object`` and an unsigned one as
``request_object_unsigned``, so their evidence is not conflated; the OAuth 2.0
parameters sent the usual way are ``form``, and a pushed request is ``par``.

The authorization endpoint relies on this. It treats a stored request as
authoritative: parameters sent alongside the ``request_uri`` are ignored, and the
early ``prompt`` / ``max_age`` checks it makes before the end-user logs in are not
repeated for it. A producer that stored an
unvalidated request would bypass those checks. The rule applies to every producer,
present and future.

Current producers:

* the pushed authorization request endpoint
  (:class:`oauth2_provider.authorization_server.views.par.PushedAuthorizationRequestView`,
  :rfc:`9126`);
* the authorization endpoint, when it sends the user to log in partway through a
  stored request, or a user who is not logged in follows one: the parameters it
  re-stores were themselves resolved from this store
  (:meth:`oauth2_provider.authorization_server.views.base.AuthorizationView._store_again`);
* the authorization endpoint, for an OpenID Connect request object once it has
  assembled and validated the request
  (:meth:`oauth2_provider.authorization_server.views.base.AuthorizationView._store_resolved_request`).
"""

import secrets
from dataclasses import dataclass
from typing import Optional

from django.db import transaction

from oauth2_provider.models import (
    AbstractStoredAuthorizationRequestSource,
    create_stored_authorization_request,
    get_stored_authorization_request_model,
)


# Request URIs use the IANA-registered URN sub-namespace (RFC 9126 §2.2 / §9.3).
REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:"


@dataclass(frozen=True)
class StoredAuthorizationRequestData:
    """A consumed stored request: its parameters and how they were confirmed.

    ``source`` is always one of
    :class:`~oauth2_provider.models.AbstractStoredAuthorizationRequest.Source`
    values; rows without usable source evidence read as ``unknown``. ``session_id``
    is blank when the request is not bound to a browser session.
    """

    parameters: dict
    source: str
    session_id: str
    client_id: str


class StoredAuthorizationRequestError(Exception):
    """A stored authorization request could not be resolved or consumed.

    Carries an OAuth ``error`` code and human-readable ``description`` for the
    view layer to render as a non-redirecting authorization error.
    """

    def __init__(self, description: str, error: str = "invalid_request") -> None:
        super().__init__(description)
        self.error = error
        self.description = description


class StoredAuthorizationRequestSessionError(StoredAuthorizationRequestError):
    """A stored request was presented by a browser session it is not bound to."""


def is_stored_request_uri(value: Optional[str]) -> bool:
    """Whether ``value`` is in the namespace of request URIs this store issues.

    This checks the form only, not that a stored request exists for it.
    """
    return bool(value) and value.startswith(REQUEST_URI_PREFIX)


def store_authorization_request(
    client_id: str,
    parameters: dict,
    *,
    expires_in: int,
    source: str = AbstractStoredAuthorizationRequestSource.UNKNOWN,
    session_id: str = "",
) -> str:
    """Persist a validated authorization request and return its ``request_uri``.

    The caller MUST have validated the request in full first; see the module
    docstring for the contract. ``source`` records how the parameters were
    confirmed and ``session_id``, when given, the browser session authorized to
    resume the request; both are empty from a producer that does not know them.
    The ``request_uri`` is bound to ``client_id``, expires after ``expires_in``
    seconds, and contains a cryptographically strong random component so it is
    infeasible to guess (RFC 9126 §2.2 / §7.1).
    """
    request_uri = REQUEST_URI_PREFIX + secrets.token_urlsafe(32)
    create_stored_authorization_request(
        request_uri=request_uri,
        client_id=client_id,
        parameters=parameters,
        expires_in=expires_in,
        source=source,
        session_id=session_id,
    )
    return request_uri


def consume_authorization_request_data(
    request_uri: str, client_id: Optional[str], *, session_id: Optional[str] = None
) -> StoredAuthorizationRequestData:
    """Atomically consume a ``request_uri`` and return its parameters and provenance.

    One-time use (RFC 9126 §4 / §7.3): the record is read and deleted under a row
    lock in a single transaction, so two concurrent authorization requests cannot
    both consume the same ``request_uri``. The client binding (RFC 9126 §2.2) is
    verified *before* deletion, so a party that merely obtained a leaked
    ``request_uri`` — and is not the bound client — cannot consume/invalidate it.

    When the row is bound to a browser session (``session_id`` was recorded when
    it was stored), the caller must present that same ``session_id``; a mismatch,
    including no session at all, is refused before deletion, so the session it
    was stored for can still open it.

    Raises :class:`StoredAuthorizationRequestError` when the ``request_uri`` is
    unknown or already used, is not bound to ``client_id``, or has expired.
    """
    stored_request_model = get_stored_authorization_request_model()
    try:
        with transaction.atomic():
            record = stored_request_model.objects.select_for_update().get(request_uri=request_uri)
            if not client_id or client_id != record.client_id:
                # Leave the record intact so the legitimate client can still use it.
                raise StoredAuthorizationRequestError("The request_uri was not issued to this client.")
            if record.session_id and record.session_id != (session_id or ""):
                # Leave the record intact so the session it was stored for can use it.
                raise StoredAuthorizationRequestSessionError(
                    "The request_uri was not issued to this browser session."
                )
            parameters = record.parameters
            source = record.request_source
            session_id = record.session_id or ""
            bound_client_id = record.client_id
            expired = record.is_expired()
            record.delete()
    except stored_request_model.DoesNotExist:
        raise StoredAuthorizationRequestError("The request_uri is invalid or has already been used.")
    if expired:
        raise StoredAuthorizationRequestError("The request_uri has expired.")
    return StoredAuthorizationRequestData(
        parameters=parameters,
        source=source,
        session_id=session_id,
        client_id=bound_client_id,
    )


def consume_authorization_request(request_uri: str, client_id: Optional[str]) -> dict:
    """Atomically consume a ``request_uri`` and return its stored parameters.

    See :func:`consume_authorization_request_data` for the one-time-use and
    client-binding rules. Use that function when the request's provenance is
    needed as well; this one keeps the long-standing parameters-only API.
    """
    return consume_authorization_request_data(request_uri, client_id).parameters
