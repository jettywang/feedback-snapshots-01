"""Django bootstrapping for the executable entry scripts."""
import os
import sys


def package_parent():
    # This file lives at <cutover_notify>/notifycut/bootstrap.py.
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def ensure_import_path():
    parent = package_parent()
    if parent not in sys.path:
        sys.path.insert(0, parent)
    return parent


def setup_django():
    ensure_import_path()
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "notifycut.settings")
    import django

    django.setup()
    return django
