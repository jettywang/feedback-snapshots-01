"""Pytest fixtures wiring the leaderboard to the two lab Redis stores."""

import os
import sys
from pathlib import Path

import pytest
import redis

# Make the .feedback package root importable inside the lab without installing.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from leaderboard.manager import CutoverManager  # noqa: E402


def _client(env_host: str, env_port: str):
    return redis.Redis(
        host=os.environ[env_host],
        port=int(os.environ[env_port]),
        decode_responses=True,
        socket_timeout=10,
    )


@pytest.fixture()
def stores():
    old = _client("LAB_OLD_HOST", "LAB_OLD_PORT")
    new = _client("LAB_NEW_HOST", "LAB_NEW_PORT")
    old.flushdb()
    new.flushdb()
    yield old, new
    old.flushdb()
    new.flushdb()


@pytest.fixture()
def board_name():
    return "b" + os.urandom(6).hex()


@pytest.fixture()
def manager(stores, board_name):
    old, new = stores
    return CutoverManager(
        old_store=old,
        new_store=new,
        board=board_name,
        secret=b"unit-test-secret-please-rotate-000",
        cursor_ttl=3600,
    )
