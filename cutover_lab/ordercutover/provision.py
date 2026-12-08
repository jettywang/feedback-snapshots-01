"""One-shot provisioning: create physical DBs then apply ORM schema."""
from .bootstrap import setup_databases


def main() -> None:
    setup_databases()
    import django

    django.setup()
    from .migrate import migrate_all

    migrate_all()


if __name__ == "__main__":
    import os

    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "ordercutover.settings")
    main()
