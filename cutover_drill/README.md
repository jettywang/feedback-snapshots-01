# T36 drill — 热切时正确归还失败作业的重试额度

Two independent Redis servers (`old` / `new`) with continuous traffic,
online migration (`Cutover.cutover`) and one symmetric rollback
(`Cutover.rollback`). The drill reproduces both incidents from the question:

1. A job's old-side attempt-1 failure notification is delayed; the new side has
   already run attempt 2. The attempt fence (`rq/attempt_fence.py`) rejects the
   older report as `stale`; the newer success, budget and status are untouched.
2. A job that exhausted its `Retry(max=...)` budget reaches a stable
   `FAILED` + `FailedJobRegistry` terminal state. Migration places it on the
   target failed registry only; a stray queue push is evicted by reconciliation.

A replayed report for the same attempt is `duplicate` and consumes the retry
opportunity at most once. Healthy jobs on both sides finish with zero failures;
the retry queue converges within 2 s after handover/drift.

## Run in the Linux lab (two Redis 7.4 sides provided by `.feedback/lab.py`)

```sh
./cutover_drill/run_lab.sh            # full drill, one client container
./cutover_drill/run_lab.sh smoke      # connectivity/shape probe
PEERS=3 ./cutover_drill/run_lab.sh    # orchestrator + load peers
```

Equivalent direct invocation:

```sh
python3 .feedback/lab.py --seconds 240 -- python -m cutover_drill.run_scenario
```

Each `lab.py` invocation creates fresh old/new Redis containers, so the whole
scenario must run in one invocation (the script does).

## Run against two local Redis servers

Point the client at two disposable servers via environment variables:

```sh
CUTOVER_OLD_HOST=127.0.0.1 CUTOVER_OLD_PORT=16491 \
CUTOVER_NEW_HOST=127.0.0.1 CUTOVER_NEW_PORT=16492 \
.venv/bin/python -m cutover_drill.run_scenario
```

## Library API

```python
from redis import Redis
from rq.cutover import Cutover

cutover = Cutover(Redis(host=old_host, port=old_port),
                  Redis(host=new_host, port=new_port), queue='default')
report = cutover.cutover()      # old -> new migration + reconciliation
print(report.summary())         # per-job cross-side reconciliation table
cutover.stabilize('new', timeout=2.0)
cutover.rollback()              # symmetric new -> old
cutover.relay_failure('new', job_id, attempt=1, execution_id='...')
```

## Tests

```sh
# against a lab Redis side:
python3 .feedback/lab.py --seconds 240 -- \
  python -m pytest -p cutover_drill.lab_redis tests/test_attempt_fence.py tests/test_cutover.py -q
```
