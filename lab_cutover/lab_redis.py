"""Pytest plugin that points the test suite at a lab Redis server.

Usage inside the lab container:
    cd /work && python3 -m pytest -p lab_cutover.lab_redis tests/test_results.py
"""
import os

from redis import Redis

import tests


def pytest_configure(config):
    host = os.environ.get('LAB_REDIS_HOST', 'old')
    port = int(os.environ.get('LAB_REDIS_PORT', '6379'))

    def _lab_connection(ssl=False):
        return Redis(host=host, port=port, db=0)

    tests.find_empty_redis_database = _lab_connection
