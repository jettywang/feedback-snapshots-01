"""Django settings for the cutover notification drill.

Two independent PostgreSQL instances are provided by the lab fixture:
``LAB_OLD_HOST`` (authority before cutover) and ``LAB_NEW_HOST`` (authority
after cutover). Both expose the same ``LAB_DB`` database with the
``LAB_USER``/``LAB_PASSWORD`` credentials.
"""
import os


def _postgres_db(side):
    return {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("LAB_DB", "lab"),
        "HOST": os.environ[f"LAB_{side}_HOST"],
        "PORT": int(os.environ.get(f"LAB_{side}_PORT", "5432")),
        "USER": os.environ.get("LAB_USER", "lab"),
        "PASSWORD": os.environ.get("LAB_PASSWORD", "lab"),
        "OPTIONS": {"connect_timeout": 8},
        "CONN_MAX_AGE": 0,
        "AUTOCOMMIT": True,
    }


# ``default`` mirrors the pre-cutover authority so Django's handler always has
# a valid default alias; every drill path pins ``old``/``new`` explicitly.
old_config = _postgres_db("OLD")
new_config = _postgres_db("NEW")
DATABASES = {
    "default": dict(old_config),
    "old": old_config,
    "new": new_config,
}

INSTALLED_APPS = ["notifycut"]

USE_TZ = True
TIME_ZONE = "UTC"
SECRET_KEY = "ss-261208-t14-cutover-notify-exercise-key"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "root": {"handlers": ["console"], "level": "WARNING"},
}
