"""Pytest plugin pointing the RQ test suite at a lab Redis side.

Usage inside a lab client container:
    cd /work && python -m pytest -p cutover_drill.lab_redis tests/test_retry.py
"""
import os

from redis import Redis

import tests


def pytest_configure(config):
    host = os.environ.get('LAB_REDIS_HOST') or os.environ.get('LAB_OLD_HOST') or 'old'
    port = int(os.environ.get('LAB_REDIS_PORT') or os.environ.get('LAB_OLD_PORT') or 6379)
    db = int(os.environ.get('LAB_REDIS_DB', '4'))

    def _lab_connection(ssl=False):
        return Redis(host=host, port=port, db=db)

    tests.find_empty_redis_database = _lab_connection
