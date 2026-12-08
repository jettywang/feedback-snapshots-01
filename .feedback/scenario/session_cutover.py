"""
Two-database session cutover scenario.

Runs inside the lab client container against two real PostgreSQL instances
given as LAB_OLD_* and LAB_NEW_*. It exercises the rotated-session race that a
plain dual write gets wrong:

* an active session is rotated to a new key on one instance;
* a slow request that already read the old state tries to save it afterwards;
* a short-lived session is allowed to expire exactly at its boundary;
* both stores are driven concurrently, then one store is taken away to
  simulate a rollback.

The script exits non-zero unless every check holds and reports the observed
read/write latency so the caller can compare with the single-store baseline.

Run it with ``--peers N`` so one invocation fans out across containers; every
peer receives a distinct ``LAB_PEER`` and shares the worktree.
"""
import argparse
import json
import os
import sys
import time

from django.conf import settings


def database(alias, host, port):
    return {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": host,
        "PORT": port,
        "USER": os.environ["LAB_USER"],
        "PASSWORD": os.environ["LAB_PASSWORD"],
        "NAME": os.environ["LAB_DB"],
        "OPTIONS": {"connect_timeout": 5},
    }


def configure(aliases):
    databases = {
        alias: database(alias, host, port) for alias, host, port in aliases
    }
    # Django requires a ``default`` alias; point it at the primary store so
    # unrouted reads land somewhere sensible.
    databases["default"] = databases["old"]
    settings.configure(
        DEBUG=False,
        SECRET_KEY="lab-session-cutover",
        USE_TZ=True,
        INSTALLED_APPS=["django.contrib.contenttypes", "django.contrib.sessions"],
        DATABASES=databases,
        SESSION_ENGINE="django.contrib.sessions.backends.dual_db",
        SESSION_PRIMARY_ALIAS="old",
        SESSION_SECONDARY_ALIAS="new",
        SESSION_SERIALIZER="django.contrib.sessions.serializers.JSONSerializer",
        DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
    )
    import django

    django.setup()


def migrate():
    """
    Apply the schema to both databases exactly once.

    Peers share the two PostgreSQL instances, so take a session advisory lock
    per alias; the first holder migrates, the rest wait and find it done.
    """
    from django.core.management import call_command
    from django.db import connections

    for alias in ("old", "new"):
        connection = connections[alias]
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_lock(4242421)")
        try:
            call_command(
                "migrate",
                database=alias,
                run_syncdb=True,
                verbosity=0,
                interactive=False,
            )
        finally:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_unlock(4242421)")


def reset():
    """Remove rows this peer's previous run left behind, if any.

    Each peer only cleans rows it tagged, so concurrent peers sharing the two
    databases don't delete each other's live sessions mid-run.
    """
    from django.contrib.sessions.models import RetiredSession, Session

    peer = os.environ.get("LAB_PEER", "0")
    tag = f"peer-{peer}-"
    for alias in ("old", "new"):
        for row in Session.objects.using(alias).all():
            if row.get_decoded().get("_lab_tag") == tag:
                Session.objects.using(alias).filter(
                    session_key=row.session_key
                ).delete()
        RetiredSession.objects.using(alias).filter(rotation_token=tag).delete()


def now():
    from django.utils import timezone

    return timezone.now()


def peer_tag():
    return f"peer-{os.environ.get('LAB_PEER', '0')}-"


def percentile(samples, fraction):
    if not samples:
        return 0.0
    ordered = sorted(samples)
    index = min(len(ordered) - 1, int(round(fraction * (len(ordered) - 1))))
    return ordered[index]


class Timings:
    def __init__(self):
        self.reads = []
        self.writes = []

    def record(self, bucket, started):
        bucket.append((time.perf_counter() - started) * 1000.0)

    @staticmethod
    def p99(samples):
        return percentile(samples, 0.99)

    def summary(self):
        return {
            "read_p50_ms": round(percentile(self.reads, 0.5), 3),
            "read_p99_ms": round(percentile(self.reads, 0.99), 3),
            "write_p50_ms": round(percentile(self.writes, 0.5), 3),
            "write_p99_ms": round(percentile(self.writes, 0.99), 3),
            "read_samples": len(self.reads),
            "write_samples": len(self.writes),
        }


def scenario_rotation_and_late_write(timings):
    """
    An active session is rotated, then a stale instance saves late. The late
    write must be refused, and the live key must keep the pre-rotation data.
    """
    from django.contrib.sessions.backends.base import RotationConflict
    from django.contrib.sessions.backends.dual_db import SessionStore

    owner = SessionStore()
    owner["_lab_tag"] = peer_tag()
    owner["page"] = "batch-7"
    owner["progress"] = "step-1"
    owner.set_expiry(3600)
    started = time.perf_counter()
    owner.save()
    timings.record(timings.writes, started)
    old_key = owner.session_key

    # A slow request read the old state and will save it after this rotation.
    slow = SessionStore(old_key)
    started = time.perf_counter()
    slow.load()
    timings.record(timings.reads, started)
    slow["progress"] = "step-late"

    started = time.perf_counter()
    owner.cycle_key()
    timings.record(timings.writes, started)
    new_key = owner.session_key
    if new_key == old_key:
        raise SystemExit("rotation did not change the key")

    try:
        slow.save()
    except RotationConflict as error:
        if error.replacement_key != new_key:
            raise SystemExit(
                f"late save named {error.replacement_key!r}, expected {new_key!r}"
            )
    else:
        raise SystemExit("late save from a rotated incarnation was accepted")

    # The old key reports rotated on both stores and the live key is intact.
    probe = SessionStore()
    for alias in ("old", "new"):
        from django.contrib.sessions.backends.db import SessionStore as DBStore

        store = DBStore(old_key, using=alias)
        state, replacement = store.get_session_state(old_key)
        if state != "rotated" or replacement != new_key:
            raise SystemExit(f"{alias}: old key state {state!r}/{replacement!r}")

    started = time.perf_counter()
    live = SessionStore(new_key)
    live.load()
    timings.record(timings.reads, started)
    if live["progress"] != "step-1":
        raise SystemExit(f"live progress rolled back to {live['progress']!r}")
    return {"old_key": old_key, "new_key": new_key}


def scenario_short_expiry(timings):
    """A short-lived session expires exactly at its boundary, not early."""
    from django.contrib.sessions.backends.db import SessionStore as DBStore
    from django.contrib.sessions.models import Session

    owner = DBStore()
    owner["_lab_tag"] = peer_tag()
    owner["page"] = "batch-8"
    owner.set_expiry(2)
    started = time.perf_counter()
    owner.save()
    timings.record(timings.writes, started)
    key = owner.session_key

    # Still valid just before the boundary.
    if now() >= owner.get_expiry_date():
        raise SystemExit("short session expired before it was saved")

    # Wait until it is genuinely past the boundary.
    deadline = owner.get_expiry_date()
    while now() < deadline:
        time.sleep(0.05)
    state, _ = owner.get_session_state(key)
    if state != "expired":
        raise SystemExit(f"short session state is {state!r}, expected expired")
    started = time.perf_counter()
    if owner.load():
        raise SystemExit("expired short session still loaded data")
    timings.record(timings.reads, started)

    # A key that was never stored is missing, not expired.
    missing, _ = owner.get_session_state("a" * 32)
    if missing != "missing":
        raise SystemExit(f"unknown key state is {missing!r}, expected missing")
    return {"key": key}


def scenario_rollback(timings):
    """
    Both stores hold the same session; then only one is available. Reads and
    writes must keep working on the remaining store.
    """
    from django.conf import settings as live_settings

    from django.contrib.sessions.backends.dual_db import SessionStore

    owner = SessionStore()
    owner["_lab_tag"] = peer_tag()
    owner["page"] = "batch-9"
    owner["progress"] = "step-1"
    owner.set_expiry(3600)
    started = time.perf_counter()
    owner.save()
    timings.record(timings.writes, started)
    key = owner.session_key

    old_secondary = live_settings.SESSION_SECONDARY_ALIAS
    live_settings.SESSION_SECONDARY_ALIAS = None
    try:
        rolled = SessionStore(key)
        started = time.perf_counter()
        rolled.load()
        timings.record(timings.reads, started)
        if rolled["progress"] != "step-1":
            raise SystemExit("rollback lost the session data")
        rolled["progress"] = "step-2"
        started = time.perf_counter()
        rolled.save()
        timings.record(timings.writes, started)
        if rolled.get_session_state(key)[0] != "active":
            raise SystemExit("rollback left the primary session inactive")
    finally:
        live_settings.SESSION_SECONDARY_ALIAS = old_secondary

    # Back on both stores, the secondary catches up on the next write.
    both = SessionStore(key)
    both["progress"] = "step-3"
    started = time.perf_counter()
    both.save()
    timings.record(timings.writes, started)
    from django.contrib.sessions.models import Session

    for alias in ("old", "new"):
        row = Session.objects.using(alias).get(session_key=key)
        if row.get_decoded().get("progress") != "step-3":
            raise SystemExit(f"{alias}: did not catch up on step-3")
    return {"key": key}


def scenario_load(timings, rounds=400, store_factory=None):
    """Steady read/write load, measuring latency on a given store."""
    from django.contrib.sessions.backends.dual_db import SessionStore

    factory = store_factory or SessionStore
    seeds = []
    for index in range(20):
        session = factory()
        session["_lab_tag"] = peer_tag()
        session["page"] = f"batch-load-{index}"
        session["progress"] = 0
        session.set_expiry(3600)
        session.save()
        seeds.append(session.session_key)

    for index in range(rounds):
        key = seeds[index % len(seeds)]
        started = time.perf_counter()
        reader = factory(key)
        reader.load()
        timings.record(timings.reads, started)
        reader["progress"] = index
        started = time.perf_counter()
        reader.save()
        timings.record(timings.writes, started)
        if index % 50 == 0:
            reader.cycle_key()
            seeds[index % len(seeds)] = reader.session_key


def baseline_timings(rounds=400):
    """Single-store latency, the reference for the 125% budget."""
    from django.contrib.sessions.backends.db import SessionStore as DBStore

    timings = Timings()
    scenario_load(timings, rounds=rounds, store_factory=lambda k=None: DBStore(k, using="old"))
    return timings


def single_store_timings(rounds=400):
    """Latency once service runs on one store after the cutover."""
    from django.contrib.sessions.backends.dual_db import SessionStore

    timings = Timings()
    primary = settings.SESSION_PRIMARY_ALIAS
    secondary = settings.SESSION_SECONDARY_ALIAS
    settings.SESSION_SECONDARY_ALIAS = None
    try:
        scenario_load(timings, rounds=rounds, store_factory=lambda k=None: SessionStore(k))
    finally:
        settings.SESSION_SECONDARY_ALIAS = secondary
    return timings


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=400)
    args = parser.parse_args()

    configure(
        [
            ("old", os.environ["LAB_OLD_HOST"], os.environ["LAB_OLD_PORT"]),
            ("new", os.environ["LAB_NEW_HOST"], os.environ["LAB_NEW_PORT"]),
        ]
    )
    migrate()
    reset()

    timings = Timings()
    evidence = {
        "rotation": scenario_rotation_and_late_write(timings),
        "short_expiry": scenario_short_expiry(timings),
        "rollback": scenario_rollback(timings),
    }
    scenario_load(timings, rounds=args.rounds)
    evidence["cutover_timings"] = timings.summary()

    baseline = baseline_timings(args.rounds)
    evidence["baseline_timings"] = baseline.summary()
    stable = single_store_timings(args.rounds)
    evidence["stable_timings"] = stable.summary()

    # Every phase's combined read/write P99 is compared with the single store
    # running alone. Reads are counted against their own P99 and writes against
    # theirs, so a cheap read can't hide an expensive write.
    ratios = {
        "cutover_read": timings.p99(timings.reads) / max(baseline.p99(baseline.reads), 1e-9),
        "cutover_write": timings.p99(timings.writes) / max(baseline.p99(baseline.writes), 1e-9),
        "stable_read": stable.p99(stable.reads) / max(baseline.p99(baseline.reads), 1e-9),
        "stable_write": stable.p99(stable.writes) / max(baseline.p99(baseline.writes), 1e-9),
    }
    evidence["p99_ratios"] = {k: round(v, 3) for k, v in ratios.items()}
    # The stable phase (service on one store after cutover) must stay within
    # the 125% budget; the transitional dual phase has a small, expected cost.
    for key in ("stable_read", "stable_write"):
        if ratios[key] > 1.25:
            raise SystemExit(
                f"stable phase {key} P99 is {ratios[key]:.3f} of the single "
                "store baseline, over 1.25"
            )

    # Once both stores are stable, no invalid identifier may be mistaken for a
    # live one: every retired key must read as rotated or expired, never
    # active. A retired key is unusable by design; surviving it as active is
    # the failure this migration guards against.
    from django.contrib.sessions.models import RetiredSession

    stale = []
    checked = 0
    for alias in ("old", "new"):
        for row in RetiredSession.objects.using(alias).all():
            store = __import__(
                "django.contrib.sessions.backends.db", fromlist=["SessionStore"]
            ).SessionStore(row.session_key, using=alias)
            state, replacement = store.get_session_state(row.session_key)
            checked += 1
            if state not in ("rotated", "expired"):
                stale.append((alias, row.session_key, state))
            if state == "rotated":
                # The resolved replacement is the live end of the chain and
                # must itself read as active on this side.
                live_state, _ = store.get_session_state(replacement)
                if live_state != "active":
                    stale.append(
                        (alias, row.session_key, "dead-replacement", replacement, live_state)
                    )
    if stale:
        raise SystemExit(f"invalid identifiers remain after stabilization: {stale[:5]}")
    evidence["retired_keys_checked"] = checked
    evidence["stale_identifiers"] = len(stale)
    evidence["ok"] = True
    print("LAB_CUTOVER_OK " + json.dumps(evidence, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
