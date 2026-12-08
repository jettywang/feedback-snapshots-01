"""Create physical databases and apply DDL for the cutover exercise.

* OLD host: two independent databases ``lab_shard_a`` / ``lab_shard_b``.
  Each owns its own integer sequence, so primary-key values overlap.
* NEW host: one ``lab_consolidated`` database.

Run inside the Linux lab where LAB_* environment variables are set.
"""
import os

import psycopg

from .settings import DATABASES, SHARD_A, SHARD_B


def _admin(host: str) -> psycopg.Connection:
    conn = psycopg.connect(
        host=host,
        port=5432,
        user=os.environ["LAB_USER"],
        password=os.environ["LAB_PASSWORD"],
        dbname="postgres",
    )
    conn.autocommit = True
    return conn


def ensure_database(host: str, name: str) -> None:
    with _admin(host) as conn, conn.cursor() as cur:
        cur.execute("select 1 from pg_database where datname=%s", (name,))
        if cur.fetchone() is None:
            cur.execute(f'CREATE DATABASE "{name}"')
            print("created database", name, "on", host)
        else:
            print("database exists", name, "on", host)


def setup_databases() -> None:
    old = DATABASES[SHARD_A]["HOST"]
    new = DATABASES["default"]["HOST"]
    ensure_database(old, "lab_shard_a")
    ensure_database(old, "lab_shard_b")
    ensure_database(new, "lab_consolidated")


if __name__ == "__main__":
    setup_databases()
