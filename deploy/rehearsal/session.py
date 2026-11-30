"""In-memory session objects used to observe real manager operations."""

from __future__ import annotations

from typing import Any, Dict, List, Sequence

from ncclient.capabilities import Capabilities


class RecordingCapabilities(Capabilities):
    """Capabilities object that records every membership test.

    ``RPC._assert()`` performs ``capability not in server_capabilities``.  That
    makes the membership hook the exact place to observe the capabilities an
    operation actually requires at runtime, including request-time checks that
    are not declared in ``DEPENDS``.
    """

    def __init__(self, capabilities: Sequence[str]):
        super().__init__(capabilities)
        self.checks: List[Dict[str, Any]] = []

    def __contains__(self, key):
        present = super().__contains__(key)
        self.checks.append({"capability": key, "present": present})
        return present

    def requirement_names(self) -> List[str]:
        names = []
        for check in self.checks:
            if check["capability"] not in names:
                names.append(check["capability"])
        return names

    def missing_names(self) -> List[str]:
        missing = []
        for check in self.checks:
            if not check["present"] and check["capability"] not in missing:
                missing.append(check["capability"])
        return missing


class RecordingSession:
    """Minimal Session stand-in; every outgoing RPC is captured, never sent."""

    def __init__(self, server_capabilities: Sequence[str], client_capabilities: Sequence[str]):
        self._server_capabilities = RecordingCapabilities(server_capabilities)
        self._client_capabilities = Capabilities(client_capabilities)
        self._listeners: List[Any] = []
        self.sent: List[str] = []
        self.closed = False
        self.taken_notifications: List[Any] = []
        self.id = 4242
        self.can_pipeline = True
        self.connected = True
        self.host = "offline-rehearsal"

    @property
    def server_capabilities(self):
        return self._server_capabilities

    @property
    def client_capabilities(self):
        return self._client_capabilities

    def send(self, request: str) -> None:
        self.sent.append(request)

    def get_listener_instance(self, cls):
        for listener in self._listeners:
            if isinstance(listener, cls):
                return listener
        return None

    def add_listener(self, listener) -> None:
        self._listeners.append(listener)

    def remove_listener(self, listener) -> None:
        if listener in self._listeners:
            self._listeners.remove(listener)

    def close(self) -> None:
        self.closed = True
        self.connected = False

    def take_notification(self, block=True, timeout=None):
        if self.taken_notifications:
            return self.taken_notifications.pop(0)
        return None

    def scp(self):
        raise OfflineViolation("scp is not available in an offline rehearsal")

    def add_listener_instance(self, listener) -> None:
        self.add_listener(listener)
