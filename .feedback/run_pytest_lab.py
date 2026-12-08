"""Run the upstream RQ pytest modules against the Linux-lab Redis service.

The stock ``tests`` harness picks an empty local Redis database (localhost). Inside
the disposable lab client Redis lives at LAB_OLD_HOST:LAB_OLD_PORT, so this runner
redirects ``tests.find_empty_redis_database`` before pytest collects the modules.
Usage: python .feedback/run_pytest_lab.py tests/test_registry.py -q
"""
import os
import sys

import pytest
from redis import Redis

import tests

HOST = os.environ.get('LAB_OLD_HOST', '127.0.0.1')
PORT = int(os.environ.get('LAB_OLD_PORT', '6379'))


def _find_empty_redis_database(ssl=False):
    for dbnum in range(4, 17):
        conn = Redis(host=HOST, port=PORT, db=dbnum, socket_timeout=10)
        if conn.dbsize() == 0:
            return conn
        conn.close()
    raise AssertionError(f'No empty Redis database found on {HOST}:{PORT}')


tests.find_empty_redis_database = _find_empty_redis_database

if __name__ == '__main__':
    args = sys.argv[1:] or ['tests']
    sys.exit(pytest.main(args))
