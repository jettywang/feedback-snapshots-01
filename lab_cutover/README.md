# Two-Redis cutover scenario

End-to-end check that RQ long-polling keeps result attribution and wait
deadlines correct while switching between two independent Redis servers.

## Topology

* two independent Redis servers reachable as `old` and `new`
* a producer enqueuing jobs on either side
* one `rq.Worker` subprocess per Redis (`worker-old`, `worker-new`)
* waiter threads issuing blocking `Job.latest_result()` calls as the
  "waiting containers"

## Coverage

* **A — wait spanning the cutover**: the first wait blocks on the old Redis
  and times out; the retry is issued on the new Redis against a shared
  monotonic deadline. The old execution later records a failure, including a
  simulated duplicate write on the new side. The execution-id and last-id
  fences keep the new execution's success as the effective terminal state.
* **B — timeout then retry**: a wait times out with nothing enqueued; the
  retry succeeds on the new side and the shared deadline is not restarted.
* **C — same job ID, different execution**: re-enqueuing a job ID produces
  distinct executions; every result stays attributable to its execution and
  the stream orders them newest first.
* **D — 400 ms consistency**: after commit, `latest_result()`,
  `return_value()`, `results()` and `get_status()` agree on one terminal
  state within 400 ms.

Normal submissions on both sides must finish with zero failures and each
terminal result carries the producing execution id.

## Running in the lab

```sh
python3 .feedback/lab.py --seconds 240 -- \
    sh -c 'cd /work && python3 -m lab_cutover.run_scenario'
```

The runner sets an experiment-scoped `RQ_KEY_PREFIX` and maps the
`LAB_*_HOST` addresses onto the container's `old` / `new` names.

The unit tests in `tests/test_results.py` can run against a lab Redis with
the bundled pytest plugin:

```sh
python3 .feedback/lab.py --seconds 240 -- \
    sh -c 'cd /work && python3 -m pytest -p lab_cutover.lab_redis tests/test_results.py'
```
