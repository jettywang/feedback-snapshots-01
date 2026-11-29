"""Stage-level connection admission for the ACME client.

An internal ACME deployment commonly fronts its directory and its issuance
services with distinct, separately managed domains.  This module lets a
deployer register, for a single connection policy, the origins that the client
is permitted to reach at each logical stage of an ACME interaction:

* :class:`PolicyScope.DIRECTORY` -- fetching the directory, nonces, account and
  other bootstrap resources,
* :class:`PolicyScope.ISSUANCE` -- order creation, authorizations, challenges
  and finalization,
* :class:`PolicyScope.CERTIFICATE` -- the final certificate (and alternative
  chain) download.

Every outbound request is converted into a :class:`TransportIntent` and is
admitted *before* any socket is opened.  Requests to an origin that has not been
registered for the relevant stage never leave the process: they are recorded as
:class:`Decision.PENDING` and raise :class:`ConnectionAdmissionError`.  This
keeps an unapproved destination in an accurate "awaiting review" state rather
than silently connecting or failing as an opaque network error.

Policies are bound to a specific ACME session (identified by its directory
URL).  Registrations, decisions and the pending-review ledger are all kept on
the policy instance, so a failed session and a session against a different,
already-approved directory cannot share or inherit each other's admissions.
"""
from __future__ import annotations

from dataclasses import dataclass
from dataclasses import field
import enum
from typing import Optional
from urllib.parse import urlsplit


class PolicyScope(enum.Enum):
    """The deployer-facing admission buckets.

    Each bucket represents one of the connection scopes that an operator is
    asked to register when onboarding an internal ACME gateway.
    """

    DIRECTORY = 'directory'
    ISSUANCE = 'issuance'
    CERTIFICATE = 'certificate'


class Stage(enum.Enum):
    """Granular transport stages used when recording a transport intent.

    Stages are finer grained than :class:`PolicyScope`; :meth:`Stage.scope`
    maps each concrete ACME interaction onto the bucket an operator registers.
    """

    DIRECTORY = ('directory', PolicyScope.DIRECTORY)
    NONCE = ('nonce', PolicyScope.DIRECTORY)
    ACCOUNT = ('account', PolicyScope.DIRECTORY)
    ORDER = ('order', PolicyScope.ISSUANCE)
    AUTHORIZATION = ('authorization', PolicyScope.ISSUANCE)
    CHALLENGE = ('challenge', PolicyScope.ISSUANCE)
    FINALIZATION = ('finalization', PolicyScope.ISSUANCE)
    REVOCATION = ('revocation', PolicyScope.ISSUANCE)
    CERTIFICATE = ('certificate', PolicyScope.CERTIFICATE)

    def __init__(self, label: str, scope: PolicyScope) -> None:
        self.label = label
        self._scope = scope

    @property
    def scope(self) -> PolicyScope:
        """The registration bucket this stage is admitted through."""
        return self._scope


class Decision(enum.Enum):
    """Outcome of admitting a single transport intent."""

    ALLOWED = 'allowed'
    PENDING = 'pending'


@dataclass(frozen=True)
class TransportIntent:
    """A recorded intention to open a connection.

    :ivar Stage stage: logical ACME stage the request belongs to.
    :ivar str method: HTTP method.
    :ivar str url: full target URL.
    :ivar str origin: scheme + host + port the request would connect to.
    :ivar PolicyScope scope: registration bucket that was evaluated.
    :ivar Decision decision: admission outcome.
    :ivar Optional[str] directory_url: directory URL identifying the session.
    """

    stage: Stage
    method: str
    url: str
    origin: str
    scope: PolicyScope
    decision: Decision
    directory_url: Optional[str] = None


@dataclass(frozen=True)
class PendingRequest:
    """A destination that was held back awaiting approval.

    :ivar Stage stage: logical ACME stage that requested the connection.
    :ivar PolicyScope scope: registration bucket that did not match.
    :ivar str method: HTTP method.
    :ivar str url: full target URL.
    :ivar str origin: scheme + host + port that would have been contacted.
    :ivar Optional[str] directory_url: directory URL identifying the session.
    """

    stage: Stage
    scope: PolicyScope
    method: str
    url: str
    origin: str
    directory_url: Optional[str] = None


class ConnectionAdmissionError(Exception):
    """Raised when a request is stopped before connecting.

    The request has not been sent; the destination is recorded on the policy
    as a pending request awaiting registration.

    :ivar PendingRequest pending: the held-back request.
    """

    def __init__(self, pending: PendingRequest) -> None:
        self.pending = pending
        super().__init__(
            f'Connection to {pending.origin} for ACME stage '
            f'{pending.stage.label!r} (scope {pending.scope.value!r}) is not '
            f'registered and is awaiting review; no connection was made to '
            f'{pending.url}')


def _origin_of(url: str) -> str:
    """Return the scheme + host + port origin for ``url``.

    Paths and query strings are ignored so that every resource hosted on a
    registered managed domain shares a single admission decision.
    """
    parts = urlsplit(url)
    if not parts.scheme or not parts.hostname:
        raise ValueError(f'Cannot determine an origin from URL: {url!r}')
    host = parts.hostname
    if parts.port is not None:
        host = f'{host}:{parts.port}'
    return f'{parts.scheme}://{host}'


def _hostname_of(origin: str) -> str:
    hostname = urlsplit(origin).hostname
    assert hostname is not None  # origins are produced by _origin_of
    return hostname


@dataclass
class ConnectionPolicy:
    """Stage-aware allowlist and transport ledger for one ACME session.

    A policy is created per ACME session and bound to that session's directory
    URL via :meth:`for_session`.  Origins are registered per :class:`PolicyScope`
    with :meth:`register`; a registered origin also admits any of its
    subdomains, matching the way a managed gateway fans a service out across
    per-environment hosts under one parent domain.

    Nothing is admitted by default: an unregistered origin is recorded as
    pending and raises :class:`ConnectionAdmissionError` before any network
    activity.  All state lives on the instance, so separate sessions --
    including a failed one and an unrelated, approved directory -- never share
    registrations or pending entries.
    """

    directory_url: Optional[str] = None
    _registrations: dict[PolicyScope, set[str]] = field(
        default_factory=lambda: {scope: set() for scope in PolicyScope})
    intents: list[TransportIntent] = field(default_factory=list)
    pending: list[PendingRequest] = field(default_factory=list)

    @classmethod
    def for_session(cls, directory_url: Optional[str] = None) -> 'ConnectionPolicy':
        """Create an empty policy bound to a specific ACME session."""
        return cls(directory_url=directory_url)

    def register(self, scope: PolicyScope, *origins: str) -> 'ConnectionPolicy':
        """Register one or more allowed origins for a scope.

        Returns ``self`` so registrations can be chained.  Origins may be given
        with or without an explicit port; the scheme, host and port are matched
        exactly, while subdomains of a registered host are also accepted.
        """
        normalized = {_origin_of(origin) for origin in origins}
        self._registrations[scope].update(normalized)
        return self

    def registered_origins(self, scope: PolicyScope) -> frozenset[str]:
        """Return the origins currently registered for ``scope``."""
        return frozenset(self._registrations[scope])

    def is_registered(self, scope: PolicyScope, url: str) -> bool:
        """Whether ``url``'s origin is admitted by ``scope``."""
        origin = _origin_of(url)
        return self._matches(scope, origin)

    def _matches(self, scope: PolicyScope, origin: str) -> bool:
        host = _hostname_of(origin)
        for allowed in self._registrations[scope]:
            if origin == allowed:
                return True
            allowed_host = _hostname_of(allowed)
            if host == allowed_host or host.endswith('.' + allowed_host):
                # Scheme/port must still agree even for subdomain matches.
                if urlsplit(origin).scheme == urlsplit(allowed).scheme and \
                        urlsplit(origin).port == urlsplit(allowed).port:
                    return True
        return False

    def admit(self, stage: Stage, method: str, url: str) -> TransportIntent:
        """Admit a request, recording the intent before connecting.

        Allowed requests are appended to :attr:`intents` and returned.
        Unregistered destinations are appended both to :attr:`intents` (as
        pending) and to :attr:`pending`, then raise
        :class:`ConnectionAdmissionError` so the caller stops before opening
        the connection.

        :raises ConnectionAdmissionError: if the origin is not registered for
            ``stage``'s scope.
        """
        scope = stage.scope
        origin = _origin_of(url)
        allowed = self._matches(scope, origin)
        decision = Decision.ALLOWED if allowed else Decision.PENDING
        intent = TransportIntent(
            stage=stage, method=method, url=url, origin=origin,
            scope=scope, decision=decision, directory_url=self.directory_url)
        self.intents.append(intent)
        if not allowed:
            pending_request = PendingRequest(
                stage=stage, scope=scope, method=method, url=url,
                origin=origin, directory_url=self.directory_url)
            self.pending.append(pending_request)
            raise ConnectionAdmissionError(pending_request)
        return intent

    def allowed_intents(self) -> list[TransportIntent]:
        """Return only the intents that were admitted."""
        return [intent for intent in self.intents
                if intent.decision == Decision.ALLOWED]

    def pending_origins(self) -> frozenset[str]:
        """Return the distinct origins currently awaiting review."""
        return frozenset(pending.origin for pending in self.pending)
