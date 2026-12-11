from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable

from aioquic.tls import SessionTicket


class SessionTicketStore:
    """An in-memory store of the TLS session tickets issued to clients.

    Tickets are keyed by the opaque ticket label a client offers during session
    resumption. The store is bounded so that the number of retained tickets (and
    hence the memory used) cannot grow without limit; once the capacity is
    reached the oldest tickets are evicted first.

    Clearing the store invalidates every previously issued ticket, so a client
    presenting one after the certificate material has been rotated falls back to
    a full handshake authenticated with the current material rather than
    resuming a session bound to the retired material.
    """

    def __init__(self, capacity: int = 1000) -> None:
        self._tickets: OrderedDict[bytes, SessionTicket] = OrderedDict()
        self.capacity = capacity

    def add(self, ticket: SessionTicket) -> None:
        self._tickets[ticket.ticket] = ticket
        self._tickets.move_to_end(ticket.ticket)
        while len(self._tickets) > self.capacity:
            self._tickets.popitem(last=False)

    def get(self, label: bytes) -> SessionTicket | None:
        ticket = self._tickets.get(label)
        if ticket is not None:
            self._tickets.move_to_end(label)
        return ticket

    def clear(self) -> None:
        self._tickets.clear()

    def __len__(self) -> int:
        return len(self._tickets)

    @property
    def fetcher(self) -> Callable[[bytes], SessionTicket | None]:
        return self.get

    @property
    def handler(self) -> Callable[[SessionTicket], None]:
        return self.add
