"""End-to-end acceptance scenario for FB-20261209-SS-T08.

Runs against two independent PostgreSQL clusters described by the ``LAB_*``
environment variables (the ``.feedback/lab.py`` fixture or
``tools/local_pg.py``).  It proves, with live backends and concurrent client
connections:

* credentials issued before/during/after cutover always stream the original
  complete bytes (SHA-256 + length);
* independently created colliding OID numbers never cause a same-number wrong
  object to be served;
* cancelled/half segmented uploads are not downloadable and leave no object
  or reference behind;
* the target database has zero orphan references and its object list matches
  the committed credential locators exactly;
* a 16 MiB attachment costs < 8 MiB extra RSS and healthy 8 KiB short writes
  have zero failures with P99 < 100 ms.

Exit code is 0 only when every check passes.  A machine-readable summary is
printed as ``T08_ACCEPTANCE_JSON {...}``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import threading
import time
import traceback
from dataclasses import asdict
from typing import Any

from . import storage
from .content import DEFAULT_CHUNK, iter_pattern, pattern_chunk
from .errors import CredentialUnavailable
from .metrics import LatencyStats, RssSampler, percentile
from .service import AttachmentCutover
from .workers import (
    CredentialRegistry,
    WorkerStats,
    cancel_chaos_loop,
    download_loop,
    migration_loop,
    stop_threads,
    upload_loop,
)

RSS_SIZE = 16 * 1024 * 1024
RSS_CREDENTIAL = "t08-rss-16m"
COLLISION_BACKDROP = 8
P99_LIMIT_MS = 100.0
RSS_LIMIT_MIB = 8.0


class Checks:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    def check(self, name: str, ok: bool, detail: Any = "") -> bool:
        self.items.append({"name": name, "ok": bool(ok), "detail": str(detail)})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""),
              flush=True)
        return bool(ok)

    @property
    def ok(self) -> bool:
        return all(item["ok"] for item in self.items)


def _banner(title: str) -> None:
    print("\n" + "=" * 78, flush=True)
    print(f"  {title}", flush=True)
    print("=" * 78, flush=True)


def _row_by_credential(cfg: Any, credential: str) -> tuple[Any, ...] | None:
    """Fetch the business row ``(credential, sha, len, oid)`` from a cluster."""
    with cfg.connection() as conn:
        return conn.execute(
            "SELECT credential, content_sha256, content_len, oid "
            "FROM lo_attachments WHERE credential = %s",
            (credential,),
        ).fetchone()


# --------------------------------------------------------------------------- #
# Individual verification phases (also reusable by reviewer probes)
# --------------------------------------------------------------------------- #

def seed_collision_backdrop(svc: AttachmentCutover, registry: CredentialRegistry,
                             per_side: int = COLLISION_BACKDROP) -> list[dict[str, Any]]:
    """Create independent native histories on both clusters.

    Both fresh clusters allocate their first large objects from the same OID
    range, so the same numeric OIDs name different bytes.  The credentials
    are role-prefixed and the content seeds differ per side.
    """
    pairs: list[dict[str, Any]] = []
    for role, seed_base in (("old", 10_000), ("new", 20_000)):
        for index in range(per_side):
            credential = f"t08-backdrop-{role}-{index:02d}"
            seed = seed_base + index
            record = svc.upload(
                iter_pattern(seed, 256 * 1024 + index * 4096, svc.chunk_size),
                credential=credential, cluster=role,
            )
            registry.add(record, seed)
            pairs.append({"role": role, "credential": credential,
                          "oid": record.oid, "sha256": record.sha256,
                          "length": record.length})
    old_oids = {p["oid"] for p in pairs if p["role"] == "old"}
    new_oids = {p["oid"] for p in pairs if p["role"] == "new"}
    collisions = sorted(old_oids & new_oids)
    print(f"collision backdrop: {per_side} objects per side; "
          f"shared numeric OIDs={collisions}", flush=True)
    return pairs


def run_rss_check(svc: AttachmentCutover, checks: Checks,
                  registry: CredentialRegistry | None = None) -> dict[str, Any]:
    _banner("PHASE RSS: 16 MiB streaming attachment (extra RSS < 8 MiB)")
    # Warm up the driver/connection machinery so the baseline is steady state.
    warm = svc.upload(pattern_chunk(1, 0, 4096), credential="t08-rss-warmup", cluster="old")
    if registry is not None:
        registry.add(warm, 1)
    sampler = RssSampler(interval=0.002).start()
    started = time.perf_counter()
    record = svc.upload(
        iter_pattern(0x543038525353, RSS_SIZE, svc.chunk_size),
        credential=RSS_CREDENTIAL, cluster="old",
    )
    upload_seconds = time.perf_counter() - started
    hasher = hashlib.sha256()
    streamed = 0
    with svc.download(RSS_CREDENTIAL) as stream:
        for chunk in stream:
            hasher.update(chunk)
            streamed += len(chunk)
    metrics = sampler.stop()
    digest_ok = hasher.hexdigest() == record.sha256 and streamed == RSS_SIZE
    checks.check("rss-16m-digest", digest_ok,
                 f"sha={hasher.hexdigest()[:16]}... len={streamed} upload={upload_seconds:.2f}s")
    checks.check("rss-extra-under-8mib", metrics["extra_mib"] < RSS_LIMIT_MIB,
                 f"extra={metrics['extra_mib']} MiB baseline={metrics['baseline_kib']:.0f} KiB "
                 f"peak={metrics['peak_kib']:.0f} KiB method={metrics['method']}")
    if registry is not None:
        registry.add(record, 0x543038525353)
    return {"record": asdict(record) if hasattr(record, "__dataclass_fields__") else {},
            "rss": metrics, "upload_seconds": round(upload_seconds, 3),
            "digest_ok": digest_ok}


def run_latency_check(svc: AttachmentCutover, checks: Checks) -> dict[str, Any]:
    _banner("PHASE LATENCY: healthy short writes (zero failures, P99 < 100 ms)")
    payload = pattern_chunk(0x5752495445, 0, 8192)

    # Raw 8 KiB lowrite round trips inside one rolled-back large object.
    raw = LatencyStats()
    with svc.old.connection() as conn:
        with conn.transaction(force_rollback=True):
            oid = storage.create_large_object(conn)
            fd = storage.open_large_object(conn, oid, write=True)
            for _ in range(20):  # warmup
                storage.write_chunk(conn, fd, payload)
            for _ in range(300):
                started = time.perf_counter()
                try:
                    storage.write_chunk(conn, fd, payload)
                except Exception as exc:  # pragma: no cover - recorded as failure
                    raw.record(time.perf_counter() - started, failed=True)
                    print("short write failure:", repr(exc), flush=True)
                else:
                    raw.record(time.perf_counter() - started)
    raw_report = raw.report()
    checks.check("short-write-zero-failures", raw_report["failures"] == 0, raw_report)
    checks.check("short-write-p99-under-100ms", raw_report["p99_ms"] < P99_LIMIT_MS,
                 f"p99={raw_report['p99_ms']} ms p50={raw_report['p50_ms']} ms "
                 f"max={raw_report['max_ms']} ms n={raw_report['count']}")

    # End-to-end small attachment uploads (connect + LO + chunks + row + commit).
    e2e = LatencyStats()
    for index in range(60):
        started = time.perf_counter()
        try:
            svc.upload(pattern_chunk(0x453245, index, 4096),
                       credential=f"t08-lat-e2e-{index:03d}", cluster="old")
        except Exception as exc:
            e2e.record(time.perf_counter() - started, failed=True)
            print("e2e upload failure:", repr(exc), flush=True)
        else:
            e2e.record(time.perf_counter() - started)
    e2e_report = e2e.report()
    checks.check("e2e-small-upload-zero-failures", e2e_report["failures"] == 0, e2e_report)
    checks.check("e2e-small-upload-p99-under-100ms", e2e_report["p99_ms"] < P99_LIMIT_MS,
                 f"p99={e2e_report['p99_ms']} ms p50={e2e_report['p50_ms']} ms")
    return {"raw_8kib": raw_report, "e2e_4kib": e2e_report}


def run_cancel_checks(svc: AttachmentCutover, checks: Checks) -> dict[str, Any]:
    _banner("PHASE CANCEL: cancelled halves are never downloadable")
    detail: dict[str, Any] = {"aborted": [], "held": {}}

    for index in range(5):
        credential = svc.simulate_cancelled_upload(
            size=768 * 1024, chunks_before_cancel=3, seed=9000 + index, cluster="old")
        try:
            svc.resolve(credential)
            downloadable = True
            reason = "resolved"
        except CredentialUnavailable as exc:
            downloadable = False
            reason = exc.reason
        detail["aborted"].append({"credential": credential, "not_downloadable": not downloadable,
                                 "reason": reason})
        checks.check(f"cancelled-upload-{index:02d}-not-downloadable", not downloadable, reason)

    # A half upload held open while migration/downloads run, then cancelled.
    held_credential = "t08-held-half-001"
    handle = svc.begin_upload(credential=held_credential, cluster="old")
    try:
        for index in range(6):  # 6 * 64 KiB = 384 KiB of an unfinished object
            handle.write(pattern_chunk(0x48454c44, index, svc.chunk_size))
        held_oid = handle.oid
        pending_batch = svc.migrate_all()  # must not migrate the uncommitted session
        try:
            svc.verify_credential(held_credential)
            held_visible = True
        except CredentialUnavailable as exc:
            held_visible = False
            held_reason = exc.reason
        detail["held"] = {"oid": held_oid, "bytes": handle.bytes_written,
                          "while_open_not_downloadable": not held_visible,
                          "reason": held_reason,
                          "migration_failures": pending_batch.failed}
        checks.check("held-half-not-visible-while-open", not held_visible, held_reason)
    finally:
        handle.cancel()
    try:
        svc.resolve(held_credential)
        after_cancel = True
    except CredentialUnavailable as exc:
        after_cancel = False
        detail["held"]["after_cancel_reason"] = exc.reason
    checks.check("held-half-gone-after-cancel", not after_cancel,
                 detail["held"].get("after_cancel_reason"))
    return detail


def run_concurrency_scenario(svc: AttachmentCutover, checks: Checks,
                             registry: CredentialRegistry) -> dict[str, Any]:
    _banner("PHASE CONCURRENCY: live uploaders/downloaders/migrator + cutover/rollback")
    stop = threading.Event()
    stats = WorkerStats()

    uploaders = [
        threading.Thread(target=upload_loop, kwargs=dict(
            service=svc, registry=registry, stop=stop, stats=stats,
            sizes=(4096, 4096, 65536, 65536, 262144, 1048576),
            rate_sleep=0.005, seed_base=11_000 + peer * 100,
            max_iterations=42), name=f"uploader-{peer}", daemon=True)
        for peer in range(2)
    ]
    downloaders = [
        threading.Thread(target=download_loop, kwargs=dict(
            service=svc, registry=registry, stop=stop, stats=stats,
            rate_sleep=0.02, seed_base=22_000 + peer * 100),
            name=f"downloader-{peer}", daemon=True)
        for peer in range(3)
    ]
    migrator = threading.Thread(target=migration_loop,
                                kwargs=dict(service=svc, stop=stop, stats=stats, interval=0.05),
                                name="migrator", daemon=True)
    canceller = threading.Thread(target=cancel_chaos_loop,
                                 kwargs=dict(service=svc, stop=stop, stats=stats, interval=0.25),
                                 name="cancel-chaos", daemon=True)

    for thread in [*downloaders, migrator, canceller]:
        thread.start()
    for thread in uploaders:
        thread.start()

    # Deterministic straddle: verify a fixed pre-cutover set across the flip.
    pre_credentials = [item.credential for item in registry.all()[:12]]
    straddle_errors: list[str] = []
    straddle_stop = threading.Event()

    def straddle_worker() -> None:
        rng_index = 0
        while not straddle_stop.is_set():
            if not pre_credentials:
                time.sleep(0.02)
                continue
            credential = pre_credentials[rng_index % len(pre_credentials)]
            rng_index += 1
            try:
                svc.verify_credential(credential)
            except Exception as exc:  # noqa: BLE001 - collected as scenario failure
                straddle_errors.append(f"{credential}: {type(exc).__name__}: {exc}")
            straddle_stop.wait(0.01)

    straddle_thread = threading.Thread(target=straddle_worker, name="straddle", daemon=True)
    straddle_thread.start()

    timeline: dict[str, Any] = {"events": []}
    try:
        for thread in uploaders:
            thread.join(timeout=120)
        checks.check("uploaders-finished", all(not t.is_alive() for t in uploaders),
                     f"registry={len(registry)}")
        time.sleep(1.0)  # let the migration loop copy the final commits
        drain_before = svc.migrate_all()
        timeline["events"].append({"at": "pre-cutover-drain", "batch": asdict(drain_before)})
        checks.check("pre-cutover-migration-zero-failures", drain_before.failed == 0,
                     f"copied={drain_before.copied} skipped={drain_before.skipped}")

        time.sleep(0.5)
        epoch_new = svc.cutover()
        timeline["cutover_epoch_new"] = epoch_new
        timeline["events"].append({"at": "cutover-new", "epoch": epoch_new})
        print(f"CUTOVER -> new authority, epoch={epoch_new}", flush=True)
        time.sleep(6.0)  # concurrent downloads straddle the flipped gate

        drain_after = svc.migrate_all()
        timeline["events"].append({"at": "post-cutover-drain", "batch": asdict(drain_after)})

        epoch_old = svc.rollback()
        timeline["rollback_epoch_old"] = epoch_old
        timeline["events"].append({"at": "rollback-old", "epoch": epoch_old})
        print(f"ROLLBACK -> old authority, epoch={epoch_old}", flush=True)
        time.sleep(3.0)

        epoch_final = svc.cutover()
        timeline["final_epoch_new"] = epoch_final
        timeline["events"].append({"at": "re-cutover-new", "epoch": epoch_final})
        print(f"CUTOVER -> new authority (final), epoch={epoch_final}", flush=True)
        time.sleep(2.0)
    finally:
        straddle_stop.set()
        straddle_thread.join(timeout=10)
        stop_threads([*downloaders, migrator, canceller], stop, join_timeout=20)

    timeline["stats"] = {
        "uploads": stats.uploads, "upload_failures": stats.upload_failures,
        "downloads_ok": stats.downloads_ok, "downloads_bad": stats.downloads_bad,
        "unavailable": stats.unavailable,
        "cancels_ok": stats.cancels_ok, "cancel_failures": stats.cancel_failures,
        "migrated_copied": stats.migrated_copied, "migrated_skipped": stats.migrated_skipped,
        "migration_failures": stats.migration_failures,
        "straddle_errors": straddle_errors[:10],
        "errors": stats.errors[:20],
        "upload_latency_p99_ms": percentile(stats.latencies_ms, 99),
    }
    print("scenario stats:", json.dumps(timeline["stats"], ensure_ascii=False), flush=True)

    checks.check("load-uploads-zero-failures", stats.upload_failures == 0,
                 f"uploads={stats.uploads} failures={stats.upload_failures}")
    checks.check("concurrent-downloads-all-verified", stats.downloads_bad == 0
                 and stats.unavailable == 0 and stats.downloads_ok > 0,
                 f"ok={stats.downloads_ok} bad={stats.downloads_bad} "
                 f"unavailable={stats.unavailable}")
    checks.check("cancel-chaos-all-half-blocked", stats.cancel_failures == 0
                 and stats.cancels_ok > 0,
                 f"blocked={stats.cancels_ok} failures={stats.cancel_failures}")
    checks.check("migration-loop-zero-failures", stats.migration_failures == 0,
                 f"copied={stats.migrated_copied} skipped={stats.migrated_skipped}")
    checks.check("straddle-downloads-across-cutover-clean", not straddle_errors,
                 straddle_errors[:3])
    checks.check("worker-error-log-empty", not stats.errors, stats.errors[:3])
    return timeline


def verify_all_credentials(svc: AttachmentCutover, checks: Checks,
                           registry: CredentialRegistry) -> dict[str, Any]:
    _banner("PHASE VERIFY: every issued credential returns original bytes")
    items = registry.all()
    routes: dict[str, int] = {}
    failures: list[dict[str, Any]] = []
    for item in items:
        try:
            record = svc.verify_credential(item.credential)
            if record.sha256 != item.sha256 or record.length != item.length:
                failures.append({"credential": item.credential, "reason": "ledger mismatch"})
            locator = svc.resolve(item.credential)
            routes[f"{locator.cfg.role}:{locator.route}"] = routes.get(
                f"{locator.cfg.role}:{locator.route}", 0) + 1
        except Exception as exc:  # noqa: BLE001
            failures.append({"credential": item.credential,
                             "reason": f"{type(exc).__name__}: {exc}"})
    checks.check("all-credentials-stream-original-bytes", not failures,
                 f"credentials={len(items)} failures={len(failures)} routes={routes}")
    if failures:
        print("failures:", json.dumps(failures[:10], ensure_ascii=False), flush=True)
    return {"total": len(items), "routes": routes, "failures": failures[:20]}


def reconcile_objects(svc: AttachmentCutover, checks: Checks,
                      registry: CredentialRegistry) -> dict[str, Any]:
    _banner("PHASE RECONCILE: object lists, OID collisions and orphan references")
    audit = svc.audit()
    checks.check("audit-no-orphan-references",
                 all(not c.orphan_references for c in audit.clusters.values()),
                 json.dumps(audit.to_dict()["clusters"], ensure_ascii=False)[:600])
    checks.check("audit-no-digest-mismatches",
                 all(not c.digest_mismatches for c in audit.clusters.values()),
                 json.dumps(audit.to_dict()["clusters"], ensure_ascii=False)[:600])
    checks.check("audit-migration-map-consistent", not audit.map_errors, audit.map_errors[:5])

    old_digests = svc.object_digests(svc.old)
    new_digests = svc.object_digests(svc.new)
    print(f"ground-truth LO objects: old={len(old_digests)} new={len(new_digests)}", flush=True)

    # Every business row must point at an existing local LO whose stream digest
    # equals the recorded credential digest (the definitive same-number check).
    binding_errors: list[str] = []
    for cfg, digests in ((svc.old, old_digests), (svc.new, new_digests)):
        with cfg.connection() as conn:
            rows = conn.execute(
                "SELECT credential, content_sha256, content_len, oid FROM lo_attachments"
            ).fetchall()
        for cred, sha, length, oid in rows:
            oid_int = int(oid)
            if oid_int not in digests:
                binding_errors.append(f"{cfg.role}:{cred} oid={oid_int} missing")
                continue
            actual_sha, actual_len = digests[oid_int]
            if actual_sha != str(sha) or actual_len != int(length):
                binding_errors.append(
                    f"{cfg.role}:{cred} oid={oid_int} wrong bytes "
                    f"(row {sha[:12]}/{length} vs stream {actual_sha[:12]}/{actual_len})")
    checks.check("every-business-reference-binds-correct-bytes", not binding_errors,
                 binding_errors[:5])

    # Exact object-list reconciliation: no committed locator missing and no
    # leftover (half / benchmark) large object without a business reference.
    for cfg, digests in ((svc.old, old_digests), (svc.new, new_digests)):
        with cfg.connection() as conn:
            row_oids = {int(r[0]) for r in conn.execute("SELECT oid FROM lo_attachments").fetchall()}
        checks.check(f"{cfg.role}-object-list-matches-business-rows",
                     set(digests) == row_oids,
                     f"lo={len(digests)} rows={len(row_oids)} "
                     f"unreferenced={sorted(set(digests) - row_oids)[:5]} "
                     f"missing={sorted(row_oids - set(digests))[:5]}")

    colliding = sorted(set(old_digests) & set(new_digests))
    differing = [oid for oid in colliding if old_digests[oid][0] != new_digests[oid][0]]
    print(f"numeric OID collisions across clusters: {len(colliding)}; "
          f"of which {len(differing)} name different content (the trap)", flush=True)
    checks.check("collision-backdrop-present", len(colliding) >= COLLISION_BACKDROP,
                 f"colliding_oids={colliding[:12]}")
    print(f"[INFO] colliding OIDs naming identical digest: "
          f"{len(colliding) - len(differing)} (hard guard is the seeded-pair "
          f"and per-row binding checks)", flush=True)

    # Deterministic trap proof: the seeded backdrop pairs were created in the
    # same order on both fresh clusters, so each pair shares an OID number but
    # carries side-specific bytes; our binding checks above never confuse them.
    backdrop_pairs_ok = True
    backdrop_detail: list[str] = []
    for index in range(COLLISION_BACKDROP):
        old_cred = f"t08-backdrop-old-{index:02d}"
        new_cred = f"t08-backdrop-new-{index:02d}"
        old_row = _row_by_credential(svc.old, old_cred)
        new_row = _row_by_credential(svc.new, new_cred)
        if old_row is None or new_row is None:
            backdrop_pairs_ok = False
            backdrop_detail.append(f"missing row {old_cred}/{new_cred}")
            continue
        old_oid, new_oid = int(old_row[3]), int(new_row[3])
        same_number = old_oid == new_oid
        distinct_bytes = old_digests.get(old_oid, ("", 0))[0] != new_digests.get(new_oid, ("", 0))[0]
        if not (same_number and distinct_bytes):
            backdrop_pairs_ok = False
        backdrop_detail.append(f"#{index} oid={old_oid}/{new_oid} same={same_number} distinct={distinct_bytes}")
    checks.check("seeded-collision-pairs-same-oid-different-bytes", backdrop_pairs_ok,
                 "; ".join(backdrop_detail[:4]))

    counts = svc.counts()
    print("cluster counts:", json.dumps(counts, ensure_ascii=False), flush=True)
    return {"old_objects": len(old_digests), "new_objects": len(new_digests),
            "colliding_oids": colliding, "colliding_different_content": len(differing),
            "binding_errors": binding_errors, "counts": counts, "audit": audit.to_dict()}


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def run_all(mode: str = "all", *, verbose: bool = True) -> tuple[bool, dict[str, Any]]:
    started = time.monotonic()
    checks = Checks()
    report: dict[str, Any] = {"mode": mode, "phases": {}}
    svc = AttachmentCutover(chunk_size=DEFAULT_CHUNK)
    svc.ensure_schema()
    registry = CredentialRegistry()

    try:
        if mode in ("all", "collision", "scenario"):
            report["phases"]["backdrop"] = seed_collision_backdrop(svc, registry)
        if mode in ("all", "rss"):
            report["phases"]["rss"] = run_rss_check(svc, checks, registry)
        if mode in ("all", "latency"):
            report["phases"]["latency"] = run_latency_check(svc, checks)
        if mode in ("all", "cancel", "scenario"):
            report["phases"]["cancel"] = run_cancel_checks(svc, checks)
        if mode in ("all", "scenario"):
            report["phases"]["scenario"] = run_concurrency_scenario(svc, checks, registry)
            final_batch = svc.migrate_all()
            report["phases"]["final_drain"] = {
                "copied": final_batch.copied, "skipped": final_batch.skipped,
                "failed": final_batch.failed, "errors": final_batch.errors[:10]}
            checks.check("final-drain-zero-failures", final_batch.failed == 0,
                         f"copied={final_batch.copied} skipped={final_batch.skipped}")
        if mode in ("all", "scenario", "collision"):
            report["phases"]["verify"] = verify_all_credentials(svc, checks, registry)
            report["phases"]["reconcile"] = reconcile_objects(svc, checks, registry)
        if mode == "audit":
            audit = svc.audit()
            report["phases"]["audit"] = audit.to_dict()
            checks.check("audit-ok", audit.ok, audit.map_errors[:5])
    except Exception:
        traceback.print_exc()
        checks.check("acceptance-phase-exception", False, "see traceback above")

    report["checks"] = checks.items
    report["ok"] = checks.ok
    report["elapsed_seconds"] = round(time.monotonic() - started, 2)
    print("\n" + "#" * 78, flush=True)
    for item in checks.items:
        print(f"[{'PASS' if item['ok'] else 'FAIL'}] {item['name']}", flush=True)
    print(f"\nT08_ACCEPTANCE_JSON {json.dumps(report, ensure_ascii=False, default=str)}",
          flush=True)
    print(f"ACCEPTANCE {'PASS' if checks.ok else 'FAIL'} in {report['elapsed_seconds']}s",
          flush=True)
    return checks.ok, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", nargs="?", default="all",
                        choices=("all", "scenario", "rss", "latency", "cancel",
                                 "collision", "audit"))
    parser.add_argument("--json-only", action="store_true",
                        help="print only the machine-readable JSON line")
    args = parser.parse_args(argv)
    ok, _report = run_all(args.mode)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
