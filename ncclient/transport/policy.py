# Copyright 2009 Shikhar Bhushan
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Connection scope admission control.

Device management entry points can be reached over more than one channel: a
local socket, an SSH or TLS session over a private (dedicated) network, or a
plain remote endpoint. Some operations are only permitted when the connection
arrives through the dedicated network.

This module lets callers *declare* the scope they expect at the entry point and
gives :mod:`ncclient.manager` a single place to *verify* that the channel that
was actually selected, together with the device identity, is admitted under one
policy. The legacy ``transport`` keyword keeps its original meaning; it never
participates in an admission decision.

Every attempt, whether admitted or rejected, is also captured by a
:class:`ConnectionDouble` so tests can assert on the local / TLS / SSH choices
without opening a real socket.
"""

import enum
import ipaddress
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Tuple


class ConnectionScope(enum.Enum):
    """Scope a caller is willing to use for a connection."""

    LOCAL = "local"
    PRIVATE = "private"
    REMOTE = "remote"
    ANY = "any"


class TransportKind(enum.Enum):
    """The channel actually selected for a connection.

    The value is the stable, public identifier recorded on the connection
    double and used in admission reasons.
    """

    LOCAL = "local"
    TLS = "tls"
    SSH = "ssh"
    IOPROC = "ioproc"
    LIBSSH = "libssh"


class DeviceIdentity:
    """The identity of the device targeted by a connection.

    Admission is decided from the channel *and* the identity, never from the
    ``transport`` argument. The identity is the host name or address together
    with the optional device name coming from ``device_params``.
    """

    def __init__(self, host=None, device_name=None, port=None):
        self.host = host
        self.device_name = device_name
        self.port = port

    @classmethod
    def from_kwds(cls, kwds):
        device_params = kwds.get("device_params") or {}
        return cls(
            host=kwds.get("host"),
            device_name=device_params.get("name"),
            port=kwds.get("port"),
        )

    def key(self):
        """Stable identity tuple used for registry lookups."""
        return (self.device_name, self.host, self.port)

    def __repr__(self):
        return "DeviceIdentity(host=%r, device_name=%r, port=%r)" % (
            self.host,
            self.device_name,
            self.port,
        )


def classify_host(host):
    """Classify a host value into a network scope.

    Literal IP addresses are classified precisely. Host names cannot be
    classified without a name lookup, so they are treated as remote rather than
    silently promoted to the private network. ``None`` (an outbound connection
    handed in through an already accepted socket) is also treated as remote.
    """
    if host is None:
        return ConnectionScope.REMOTE
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return ConnectionScope.REMOTE
    if address.is_loopback or address.is_link_local:
        return ConnectionScope.LOCAL
    if address.is_private or getattr(address, "is_unique_local", False):
        return ConnectionScope.PRIVATE
    return ConnectionScope.REMOTE


def transport_scope(kind, identity):
    """Resolve the effective scope of a selected channel.

    The local transports (:data:`TransportKind.LOCAL` and
    :data:`TransportKind.IOPROC`) never leave the machine and are always local.
    SSH and TLS inherit their scope from where the device identity resolves.
    """
    if kind in (TransportKind.LOCAL, TransportKind.IOPROC):
        return ConnectionScope.LOCAL
    return classify_host(identity.host)


@dataclass
class AdmissionDecision:
    """Result of evaluating one connection under a policy."""

    admitted: bool
    kind: TransportKind
    scope: ConnectionScope
    identity: DeviceIdentity
    reason: str
    requested_scope: ConnectionScope = ConnectionScope.ANY
    alternatives: Tuple["AdmissionDecision", ...] = field(default_factory=tuple)

    def __bool__(self):
        return self.admitted


class ConnectionDouble:
    """Test double recording every admission evaluation.

    It records the local, TLS and SSH choices in evaluation order. Each entry is
    an :class:`AdmissionDecision`, so a test can inspect the selected channel,
    the effective scope, the device identity and the reason given.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._decisions: List[AdmissionDecision] = []

    def record(self, decision):
        with self._lock:
            self._decisions.append(decision)
        return decision

    @property
    def decisions(self):
        with self._lock:
            return list(self._decisions)

    @property
    def last(self):
        with self._lock:
            return self._decisions[-1] if self._decisions else None

    def for_kind(self, kind):
        with self._lock:
            return [d for d in self._decisions if d.kind == kind]

    @property
    def kinds(self):
        with self._lock:
            return [d.kind for d in self._decisions]

    @property
    def admitted_kinds(self):
        with self._lock:
            return [d.kind for d in self._decisions if d.admitted]

    @property
    def rejected_kinds(self):
        with self._lock:
            return [d.kind for d in self._decisions if not d.admitted]

    def reset(self):
        with self._lock:
            self._decisions = []


class ConnectionPolicy:
    """Declarative admission policy for connection entry points.

    A policy maps each :class:`TransportKind` to the scopes it is allowed to
    use. Specific device identities can be registered as approved alternatives
    for a transport. The same rules and reason wording are applied to the
    primary channel and every supported alternative.
    """

    DEFAULT_ALLOWED: Dict[TransportKind, Tuple[ConnectionScope, ...]] = {
        TransportKind.LOCAL: (ConnectionScope.LOCAL,),
        TransportKind.IOPROC: (ConnectionScope.LOCAL,),
        TransportKind.TLS: (
            ConnectionScope.PRIVATE,
            ConnectionScope.REMOTE,
            ConnectionScope.LOCAL,
        ),
        TransportKind.SSH: (
            ConnectionScope.PRIVATE,
            ConnectionScope.REMOTE,
            ConnectionScope.LOCAL,
        ),
        TransportKind.LIBSSH: (
            ConnectionScope.PRIVATE,
            ConnectionScope.REMOTE,
            ConnectionScope.LOCAL,
        ),
    }

    def __init__(self, allowed=None, approved_alternatives=None, double=None):
        self._allowed: Dict[TransportKind, Tuple[ConnectionScope, ...]] = {
            kind: tuple(scopes) for kind, scopes in self.DEFAULT_ALLOWED.items()
        }
        if allowed:
            for kind, scopes in allowed.items():
                self._allowed[self._as_kind(kind)] = tuple(
                    self._as_scope(scope) for scope in scopes
                )
        # kind -> set of DeviceIdentity.key() explicitly approved
        self._approved: Dict[TransportKind, set] = {}
        if approved_alternatives:
            for kind, identities in approved_alternatives.items():
                kind = self._as_kind(kind)
                self._approved.setdefault(kind, set()).update(
                    self._as_identity(identity).key() for identity in identities
                )
        self.double = double

    @staticmethod
    def _as_kind(value):
        if isinstance(value, TransportKind):
            return value
        return TransportKind(value)

    @staticmethod
    def _as_scope(value):
        if isinstance(value, ConnectionScope):
            return value
        return ConnectionScope(value)

    @staticmethod
    def _as_identity(value):
        if isinstance(value, DeviceIdentity):
            return value
        if isinstance(value, dict):
            return DeviceIdentity(**value)
        if isinstance(value, (tuple, list)):
            device_name, host = (list(value) + [None, None])[:2]
            return DeviceIdentity(host=host, device_name=device_name)
        return DeviceIdentity(host=value)

    def allow(self, kind, *scopes):
        """Declare the scopes a transport may use, replacing prior entries."""
        self._allowed[self._as_kind(kind)] = tuple(
            self._as_scope(scope) for scope in scopes
        )
        return self

    def approve_alternative(self, kind, identity):
        """Register an approved alternative channel for a device identity."""
        kind = self._as_kind(kind)
        self._approved.setdefault(kind, set()).add(
            self._as_identity(identity).key()
        )
        return self

    def is_approved_alternative(self, kind, identity):
        kind = self._as_kind(kind)
        return identity.key() in self._approved.get(kind, set())

    def allowed_scopes(self, kind):
        return self._allowed.get(self._as_kind(kind), ())

    def _scope_allowed(self, kind, scope):
        allowed = self.allowed_scopes(kind)
        return (
            ConnectionScope.ANY in allowed
            or scope in allowed
        )

    def evaluate(self, kind, identity, requested_scope=ConnectionScope.ANY):
        """Evaluate one channel without recording it.

        Returns an :class:`AdmissionDecision` carrying a human readable reason
        regardless of the outcome, so the same wording is reused for primary
        channels and supported alternatives.
        """
        kind = self._as_kind(kind)
        requested_scope = self._as_scope(requested_scope)
        scope = transport_scope(kind, identity)

        if self.is_approved_alternative(kind, identity):
            reason = (
                "approved alternative: %s is registered for %s"
                % (kind.value, identity)
            )
            return AdmissionDecision(
                True, kind, scope, identity, reason, requested_scope
            )

        if scope not in self._iter_requested_scopes(requested_scope):
            reason = (
                "declared scope '%s' does not cover %s scope '%s' for %s to %s"
                % (
                    requested_scope.value,
                    kind.value,
                    scope.value,
                    kind.value,
                    identity,
                )
            )
            return AdmissionDecision(
                False, kind, scope, identity, reason, requested_scope
            )

        if not self._scope_allowed(kind, scope):
            reason = (
                "transport '%s' is not admitted for scope '%s' to %s"
                % (kind.value, scope.value, identity)
            )
            return AdmissionDecision(
                False, kind, scope, identity, reason, requested_scope
            )

        reason = (
            "admitted %s over scope '%s' to %s"
            % (kind.value, scope.value, identity)
        )
        return AdmissionDecision(
            True, kind, scope, identity, reason, requested_scope
        )

    @staticmethod
    def _iter_requested_scopes(requested_scope):
        if requested_scope == ConnectionScope.ANY:
            # ``ANY`` is a wildcard rather than a concrete network scope, so it
            # expands to every scope a channel could actually resolve to.
            return (
                ConnectionScope.LOCAL,
                ConnectionScope.PRIVATE,
                ConnectionScope.REMOTE,
            )
        return (requested_scope,)

    def admit(self, kind, identity, requested_scope=ConnectionScope.ANY):
        """Evaluate a channel, record it on the double, and return the decision."""
        decision = self.evaluate(kind, identity, requested_scope)
        if self.double is not None:
            self.double.record(decision)
        return decision

    def evaluate_alternatives(
        self,
        kinds,
        identity,
        requested_scope=ConnectionScope.ANY,
    ):
        """Evaluate supported alternative channels under the same policy.

        Returns a tuple of :class:`AdmissionDecision` objects in the order the
        alternatives are offered. Each decision's reason follows the same rules
        as the primary evaluation.
        """
        requested_scope = self._as_scope(requested_scope)
        return tuple(
            self.evaluate(self._as_kind(kind), identity, requested_scope)
            for kind in kinds
        )


_DEFAULT_POLICY = ConnectionPolicy()
_DEFAULT_DOUBLE = ConnectionDouble()
_DEFAULT_POLICY.double = _DEFAULT_DOUBLE


def default_policy():
    """Process-wide policy used when a caller does not supply one."""
    return _DEFAULT_POLICY


def default_double():
    """Process-wide connection double shared by the default policy."""
    return _DEFAULT_DOUBLE
