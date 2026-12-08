"""Cutover-safe transactional notification isolation exercise (SS-261208-T14).

The package implements a Django service that persists domain events on two
independent PostgreSQL databases (old/new) during a database cutover and
delivers exactly one notification per actually-committed event. Rolled-back
savepoint segments never produce notifications; committed events on either
side are reconciled by an independent consumer/relay.
"""

__version__ = "1.0.0"
