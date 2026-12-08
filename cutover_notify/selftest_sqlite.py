#!/usr/bin/env python3
"""Fast host-side logic/integration self-test using two file-based SQLite
aliases. Drives the SAME service functions, ledger, consumer scan and
reconciliation oracle the PostgreSQL drill uses, including concurrent threads
and duplicate credentials. The HTTP boundary itself is exercised by the lab
drill (host sandbox forbids listening sockets).

Run with the repository venv:
    .venv/bin/python cutover_notify/selftest_sqlite.py
"""
import itertools
import os
import random
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from django.conf import settings  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="t14-selftest-",
                            dir=os.environ.get("TMPDIR", "/tmp")))
settings.configure(
    DEBUG=False,
    USE_TZ=True,
    SECRET_KEY="selftest",
    INSTALLED_APPS=["notifycut"],
    DATABASES={
        "default": {"ENGINE": "django.db.backends.sqlite3",
                    "NAME": str(TMP / "old.db")},
        "old": {"ENGINE": "django.db.backends.sqlite3",
                "NAME": str(TMP / "old.db")},
        "new": {"ENGINE": "django.db.backends.sqlite3",
                "NAME": str(TMP / "new.db")},
    },
)
import django  # noqa: E402

django.setup()

from notifycut import service  # noqa: E402
from notifycut.consumer_worker import scan_outbox, MarkBuffer  # noqa: E402
from notifycut.ledger import NotificationLedger, latency_summary  # noqa: E402
from notifycut.loadgen import Expectations  # noqa: E402
from notifycut.models import EventRecord  # noqa: E402
from notifycut.paths import RunPaths  # noqa: E402
from notifycut.reconcile import reconcile  # noqa: E402


def main():
    run_id = "selftest-" + time.strftime("%H%M%S")
    paths = RunPaths(root=str(TMP))
    paths.write_authority("old")
    ledger = NotificationLedger(paths.ledger_db)
    expectations = Expectations(run_id)

    print("== provision sqlite tables ==")
    print(service.provision_schema())

    print("== core savepoint probe (both aliases) ==")
    assert all(item["fired"] == ["outer"]
               for item in service.core_savepoint_probe())
    print("core probe OK")

    print("== naive reproduction ==")
    naive = service.naive_inline_notification_repro(run_id, count=4)
    assert naive["false_notification_count"] == 4
    print("naive false sends:", naive["false_notification_count"], "(rows absent)")

    # No broker in the host self-test; commit hints fail closed and the
    # outbox scan is the delivery path under test.
    service.configure(broker_url="http://127.0.0.1:9")

    print("== explicit duplicate credential ==")
    first = service.submit_event(run_id=run_id, credential=f"{run_id}-dup",
                                 alias="old", kind="normal", phase="baseline")
    second = service.submit_event(run_id=run_id, credential=f"{run_id}-dup",
                                 alias="old", kind="normal", phase="baseline")
    assert first["outcome"] == "created" and second["outcome"] == "replayed"
    assert EventRecord.objects.using("old").filter(
        credential=f"{run_id}-dup").count() == 1
    expectations.add_committed(f"{run_id}-dup", "old", "normal", "baseline",
                               first["event_id"])

    print("== concurrent mixed workload (160 logical requests, 4 threads) ==")
    rng = random.Random(7)
    counter = itertools.count(1)
    errors = []

    def one_request():
        try:
            idx = next(counter)
            credential = f"{run_id}-mix-{idx:05d}-{rng.getrandbits(32):08x}"
            choice = rng.random()
            alias = "old" if idx % 3 else "new"
            if choice < 0.60:
                result = service.submit_event(
                    run_id=run_id, credential=credential, alias=alias,
                    kind="normal", phase="baseline")
                expectations.add_committed(
                    result["credential"], result["alias"], "normal",
                    "baseline", result["event_id"])
            elif choice < 0.85:
                result = service.inner_rollback_scenario(
                    run_id=run_id, credential=credential, alias=alias,
                    phase="baseline")
                expectations.add_committed(
                    result["committed"]["credential"],
                    result["committed"]["alias"], "rollback_committed",
                    "baseline", result["committed"]["event_id"])
                expectations.add_rolled_back(
                    result["rolled_back"]["credential"],
                    result["rolled_back"]["alias"])
            else:
                result = service.submit_event(
                    run_id=run_id, credential=credential, alias=alias,
                    kind="normal", phase="baseline")
                replay = service.submit_event(
                    run_id=run_id, credential=credential, alias=alias,
                    kind="normal", phase="baseline")
                assert replay["outcome"] == "replayed", replay
                expectations.add_committed(
                    result["credential"], result["alias"], "normal",
                    "baseline", result["event_id"])
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{type(exc).__name__}: {exc}")

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda _: one_request(), range(160)))
    assert not errors, errors[:5]
    print(f"workload done; committed expectations="
          f"{len(expectations.committed)} rolled={len(expectations.rolled_back)}")

    print("== reload-before milestone + orphan seeds ==")
    before = service.submit_event(
        run_id=run_id, credential=f"{run_id}-reload-before", alias="old",
        kind="reload_before", phase="cutover")
    expectations.add_committed(before["credential"], "old", "reload_before",
                               "cutover", before["event_id"])
    after = service.submit_event(
        run_id=run_id, credential=f"{run_id}-reload-after", alias="new",
        kind="reload_after", phase="cutover")
    expectations.add_committed(after["credential"], "new", "reload_after",
                               "cutover", after["event_id"])
    for alias in ("old", "new"):
        seed = service.seed_orphan_committed(
            run_id=run_id, credential=f"{run_id}-orphan-{alias}", alias=alias)
        expectations.add_committed(seed["credential"], alias,
                                   "recovery_orphan", "recovery",
                                   seed["event_id"])

    print("== consumer outbox scan until ledger complete ==")
    known = ledger.known_event_ids()
    marks = MarkBuffer()
    counters = {"delivered": 0}
    notified_creds = set()
    for _ in range(30):
        scan_outbox(ledger, known, marks, counters)
        marks.flush()
        notified_creds = {row["credential"] for row in ledger.rows(run_id)}
        if all(c in notified_creds for c in expectations.committed):
            break
        time.sleep(0.1)
    missing = [c for c in expectations.committed if c not in notified_creds]
    assert not missing, f"undelivered: {missing[:5]}"
    leaked = [c for c in expectations.rolled_back if c in notified_creds]
    assert not leaked, f"rollback leaked: {leaked}"
    print(f"ledger notifications={len(notified_creds)}; rollback leaks=0")

    base_lat = latency_summary(
        [r["latency_ms"] for r in ledger.rows(run_id)
         if r["phase"] == "baseline" and r["latency_ms"] is not None])
    cut_lat = latency_summary(
        [r["latency_ms"] for r in ledger.rows(run_id)
         if r["phase"] == "cutover" and r["latency_ms"] is not None])
    print("baseline latency summary:", base_lat)
    print("cutover latency summary:", cut_lat)

    result = reconcile(run_id, expectations, ledger,
                       latency_base=base_lat, latency_cut=cut_lat)
    for check in result["checks"]:
        print(f"  [{'PASS' if check['ok'] else 'FAIL'}] {check['name']} "
              f":: {check['detail']}")
    print("counts:", result["counts"])
    ledger.close()
    assert result["pass"], "reconcile failed"
    print("SELFTEST_SQLITE_OK")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback
        traceback.print_exc()
        sys.exit(1)
