"""Django settings for the order-archive cutover exercise.

Two *independent* legacy PostgreSQL shards live on the OLD host (separate
databases, each issuing its own integer primary keys). The consolidated
archive lives on the NEW host. The legacy shards never see each other's
rows, which is exactly why their integer primary keys collide once merged.
"""
import os

OLD_HOST = os.environ["LAB_OLD_HOST"]
NEW_HOST = os.environ["LAB_NEW_HOST"]
PORT = int(os.environ.get("LAB_OLD_PORT", "5432"))
USER = os.environ["LAB_USER"]
PASSWORD = os.environ["LAB_PASSWORD"]

SHARD_A = "shard_a"
SHARD_B = "shard_b"
SHARDS = (SHARD_A, SHARD_B)

# A request always carries this logical source. Routing never guesses from a
# bare integer because the same integer exists in both shards.
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "lab_consolidated",
        "HOST": NEW_HOST,
        "PORT": PORT,
        "USER": USER,
        "PASSWORD": PASSWORD,
    },
    SHARD_A: {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "lab_shard_a",
        "HOST": OLD_HOST,
        "PORT": PORT,
        "USER": USER,
        "PASSWORD": PASSWORD,
    },
    SHARD_B: {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "lab_shard_b",
        "HOST": OLD_HOST,
        "PORT": PORT,
        "USER": USER,
        "PASSWORD": PASSWORD,
    },
}

DATABASE_ROUTERS = ["ordercutover.router.ShardRouter"]

INSTALLED_APPS = ["ordercutover.archive"]
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
USE_TZ = True
SECRET_KEY = "cutover-exercise-not-a-secret"
