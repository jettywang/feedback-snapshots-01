from __future__ import annotations

import datetime

from aioquic.tls import CipherSuite, SessionTicket

from hypercorn.protocol.ticket_store import SessionTicketStore


def _ticket(label: bytes) -> SessionTicket:
    now = datetime.datetime.now(datetime.timezone.utc)
    return SessionTicket(
        age_add=0,
        cipher_suite=CipherSuite.TLS_AES_128_GCM_SHA256,
        not_valid_after=now + datetime.timedelta(hours=1),
        not_valid_before=now,
        resumption_secret=b"resumption-secret",
        server_name="localhost",
        ticket=label,
    )


def test_handler_stores_and_fetcher_returns_ticket() -> None:
    store = SessionTicketStore()
    ticket = _ticket(b"ticket-1")

    store.handler(ticket)

    assert len(store) == 1
    assert store.fetcher(b"ticket-1") is ticket


def test_fetcher_returns_none_for_unknown_label() -> None:
    store = SessionTicketStore()

    assert store.fetcher(b"missing") is None


def test_capacity_evicts_least_recently_used() -> None:
    store = SessionTicketStore(capacity=2)
    first = _ticket(b"first")
    second = _ticket(b"second")
    third = _ticket(b"third")

    store.add(first)
    store.add(second)
    # Touching ``first`` makes ``second`` the least recently used ticket.
    assert store.get(b"first") is first
    store.add(third)

    assert len(store) == 2
    assert store.get(b"second") is None
    assert store.get(b"first") is first
    assert store.get(b"third") is third


def test_clear_invalidates_every_ticket() -> None:
    store = SessionTicketStore()
    store.add(_ticket(b"a"))
    store.add(_ticket(b"b"))

    store.clear()

    assert len(store) == 0
    assert store.fetcher(b"a") is None
    assert store.fetcher(b"b") is None
