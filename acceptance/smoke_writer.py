"""Fast lab smoke for bizwriter against fresh OLD/NEW PostgreSQL (1 peer)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bizwriter import BizRecord, ReceiptLog, RobustWriter  # noqa: E402

TAG = os.environ.get("LAB_EXPERIMENT", "smoke")
RUN_DIR = Path(__file__).resolve().parent / "runs" / TAG
RUN_DIR.mkdir(parents=True, exist_ok=True)
log = ReceiptLog(RUN_DIR / "smoke-receipts.jsonl")

old = RobustWriter("old", "smoke_biz", TAG, log).connect()
new = RobustWriter("new", "smoke_biz", TAG, log).connect()
old.ensure_schema()
new.ensure_schema()
print("SMOKE schema OK on both sides", flush=True)

valid = [BizRecord(f"SMOKE-{TAG}-{i}", "smoke", "smoke-win", i, line="smoke") for i in range(20)]
out = old.commit_batch(valid)
print("SMOKE valid batch:", out["status_counts"], "present_after_fast=", out["present_after_fast"], flush=True)
assert out["status_counts"]["committed"] == 20 and out["status_counts"]["failed"] == 0

poison = [BizRecord(f"SMOKE-{TAG}-bad", "smoke", "smoke-bad", 99, status="poison-value")]
out_bad = old.commit_batch(poison)
print("SMOKE poison:", out_bad["status_counts"], "sqlstate=",
      out_bad["receipts"][0].get("failure", {}).get("sqlstate"), flush=True)
assert out_bad["status_counts"]["failed"] == 1
assert out_bad["receipts"][0]["failure"]["sqlstate"] == "23514"

kill_recs = [BizRecord(f"SMOKE-{TAG}-k{i}", "smoke", "smoke-kill", i) for i in range(30)]
evidence: dict = {}
out_kill = new.commit_batch(kill_recs, kill=(0.03, 0), kill_evidence=evidence)
print("SMOKE kill evidence:", out_kill.get("kill"), flush=True)
print("SMOKE kill batch exc:", out_kill["fast_exc"], "counts=", out_kill["status_counts"], flush=True)
assert out_kill["status_counts"]["committed"] == 30

bench = old.run_benchmark(window_prefix="smoke-bench", rounds=1, round_seconds=1.0,
                          batch_size=128, key_prefix="SBM-")
print("SMOKE benchmark:", bench, flush=True)
assert bench[0]["db_count"] > 0 and not bench[0]["fast_error"]

mig = old.copy_all_rows_to(new)
print("SMOKE migration:", mig, flush=True)

dupes_new = new.conn.execute(
    "SELECT count(*) FROM (SELECT biz_no FROM smoke_biz GROUP BY biz_no HAVING count(*)>1) d"
).fetchone()[0]
dupes_old = old.conn.execute(
    "SELECT count(*) FROM (SELECT biz_no FROM smoke_biz GROUP BY biz_no HAVING count(*)>1) d"
).fetchone()[0]
print("SMOKE duplicate groups old/new:", dupes_old, dupes_new, flush=True)
assert dupes_old == 0 and dupes_new == 0

old.close()
new.close()
print("SMOKE_WRITER_OK", flush=True)
