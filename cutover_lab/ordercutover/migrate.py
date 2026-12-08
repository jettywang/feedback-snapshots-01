"""Create ORM schema directly on all three physical databases.

Uses ``run_syncdb`` so the tables are created straight from the current models
without generating and applying migration files; that keeps each fresh lab
invocation (whose databases are ephemeral) fast and deterministic.
"""
from django.core.management import call_command

from .settings import SHARD_A, SHARD_B


def migrate_all() -> None:
    for alias in ("default", SHARD_A, SHARD_B):
        call_command(
            "migrate",
            "archive",
            database=alias,
            verbosity=0,
            run_syncdb=True,
        )
    print("schema synced to default,", SHARD_A, SHARD_B)


if __name__ == "__main__":
    import django

    django.setup()
    migrate_all()
