"""Print a human-readable verdict from cutover_report.json."""
import json
from pathlib import Path

report = json.loads(
    (Path(__file__).resolve().parent / "out" / "cutover_report.json").read_text()
)
audit = report["audit"]
bench = report["latency_benchmark"]

print("== No-idempotency reproduction (the original incident) ==")
b = report["buggy_baseline"]
print(
    f"  {b['items']} items -> {b['total_effects']} effects; "
    f"{b['duplicate_effects']} items executed on BOTH Redis instances"
)

print("\n== Pending (PEL/lag) at each cutover stage ==")
for cp in report["checkpoints"]:
    old, new = cp["old"], cp["new"]
    print(
        f"  {cp['label']}\n"
        f"    old: pending={old['group_pending']} lag={old['group_lag']} "
        f"by_consumer={old['by_consumer']}\n"
        f"    new: pending={new['group_pending']} lag={new['group_lag']} "
        f"by_consumer={new['by_consumer']}"
    )

print("\n== Exactly-once audit ==")
for name, ok in audit["assertions"].items():
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")

print("\n== Per-item ownership ==")
c = audit["counts"]
print(
    f"  producer dual={c['producer_dual']} new-only={c['producer_new_only']} "
    f"total={c['producer_dual'] + c['producer_new_only']}"
)
print(
    f"  unique business effects={c['unique_business_effects']} "
    f"owner sides={c['effect_owner_sides']}"
)
print(
    f"  reaper-only routed={c['reaper_only_total']} "
    f"recovered after blackout={c['reaper_only_reaped_after_blackout']}"
)
print(f"  reaper stats={report['reaper']['stats']}")

print("\n== P99 latency (normal events, end-to-end XADD->ACK) ==")
print(
    f"  plain P99={bench['plain_p99_ms']}ms, cutover P99="
    f"{bench['cutover_p99_ms']}ms, delta={bench['p99_delta_ms']}ms "
    f"(budget +150ms, within={bench['within_budget']}, "
    f"samples_complete={bench['samples_complete']})"
)

raise SystemExit(0 if audit["all_passed"] and bench["within_budget"] else 1)
