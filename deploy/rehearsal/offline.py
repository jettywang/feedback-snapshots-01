"""Network guards for the rehearsal.

The rehearsal instantiates real handlers and manager operations, but it must
never touch a device.  These helpers make that a hard property: profiles that
ask to connect are rejected, and any accidental socket connect is converted
into an immediate error while a run is in progress.
"""

from __future__ import annotations

import socket
from contextlib import contextmanager
from typing import Any, Dict, List


class OfflineViolation(RuntimeError):
    """Raised when a rehearsal profile or code path tries to use the network."""


class NetworkBlocked(OfflineViolation):
    """Raised when code under rehearsal attempts to connect a socket."""


def assert_offline_profile(profile: Dict[str, Any]) -> None:
    transport = profile.get("transport") or {}
    if transport.get("mode") != "offline" or transport.get("connect") is not False:
        raise OfflineViolation(
            "Rehearsal profiles must declare transport.mode='offline' and "
            "transport.connect=false; refusing profile %r" % profile.get("profile_id")
        )


class NetworkGuard:
    def __init__(self):
        self.attempts: List[str] = []

    def record(self, target: Any) -> None:
        self.attempts.append(repr(target))

    def as_dict(self) -> Dict[str, Any]:
        return {
            "mode": "blocked",
            "guarded_calls": ["socket.connect", "socket.connect_ex", "socket.create_connection"],
            "connection_attempts": len(self.attempts),
            "attempted_targets": list(self.attempts),
        }


@contextmanager
def forbid_network():
    """Fail loudly if anything tries to open a network connection."""

    guard = NetworkGuard()
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_create_connection = socket.create_connection

    def blocked(*args, **kwargs):
        target = args[1] if len(args) > 1 else kwargs.get("address")
        if target is None and args:
            target = args[0]
        guard.record(target)
        raise NetworkBlocked(
            "offline rehearsal blocked a network connection to %r" % (target,)
        )

    socket.socket.connect = blocked
    socket.socket.connect_ex = blocked
    socket.create_connection = blocked
    try:
        yield guard
    finally:
        socket.socket.connect = original_connect
        socket.socket.connect_ex = original_connect_ex
        socket.create_connection = original_create_connection
