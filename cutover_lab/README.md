# Dual-broker cutover scenario

This package is the runnable answer to the FB-20261209-SS-T22 exercise: a continuous publisher fleet hands traffic from the old broker to a RabbitMQ target while the target reports a short resource-driven write block, the old side keeps confirming accepted messages, every real confirmation keeps attributable provenance, healthy traffic has zero failures, and each publisher process keeps its extra pending content below 12 MiB.

It uses `pika.Connection` from `pika.adapters.thread_safe_connection`, the background-IOLoop client in this tree: sends run on one I/O thread, publisher confirms and `Connection.Blocked`/`Unblocked` are dispatched on bounded worker pools, and `basic_publish` already applies a 256 KiB hand-off gate. The application adds the missing cutover policy: per-side confirm windows, block-aware routing, attribution ledgers and the scenario driver.

## Run in the Linux lab

From the repository root on the host, the lab launcher runs one disposable Linux client with fresh old and new RabbitMQ containers and exports `LAB_OLD_HOST`, `LAB_OLD_PORT`, `LAB_NEW_HOST`, `LAB_NEW_PORT`, `LAB_USER` and `LAB_PASSWORD`:

```sh
python3 .feedback/lab.py --seconds 240 -- python3 examples/cutover_lab_scenario.py \
  --publishers 3 --total 120
```

For a fast iteration pass use `--quick` (about 90 seconds inside the container):

```sh
python3 .feedback/lab.py --seconds 200 -- python3 examples/cutover_lab_scenario.py --quick
```

The script reads the `LAB_*` variables by default, so inside the lab no host arguments are needed. It also runs against any two RabbitMQ brokers with explicit `--old-host`, `--new-host`, `--user` and `--password` arguments.

A run creates `.cutover-run/<run-id>/` (the path is printed as `RUN_DIR=`). The driver prints `CUTOVER_VERIFY_PASS` only when every acceptance check passes and exits 0; any failed check prints `CUTOVER_VERIFY_FAIL` and exits 1.

## Scenario timeline

1. The driver starts one verifier consumer on each side's durable traffic queue (`cutover-traffic-old`, `cutover-traffic-new`).
2. It launches `--publishers` independent OS processes (`python -m cutover_lab.scenario --worker`), each owning one confirm-enabled channel per side and writing its own JSONL ledgers.
3. For the first `--cutover-at` seconds every publisher prefers OLD, establishing the pre-cutover baseline.
4. After cutover the preferred side is NEW. At `--block-start` the injector floods the durable `cutover-fill` queue on NEW with 128 KiB persistent messages. The 160 MiB tmpfs data volume in the lab broker trips RabbitMQ's disk free alarm (default 50 MiB free limit), and the NEW publishing connections receive `Connection.Blocked`, which the terminal prints as `[BLOCKED]`.
5. While the block lasts (`--block-hold`), each publisher routes new messages to OLD because its NEW side state is blocked; OLD confirms keep arriving and are recorded with timestamps inside the block window.
6. The driver purges `cutover-fill` first through the RabbitMQ management HTTP API (port 15672) and falls back to AMQP `queue_purge`. The disk monitor clears the alarm, the brokers send `Connection.Unblocked` (`[UNBLOCKED]`), and the bounded NEW in-flight set drains into confirmations timestamped after recovery.
7. Publishers keep shipping to NEW for the rest of `--total`, then drain their outstanding confirms. The driver merges all ledgers, checks the contract and writes `verdict.json`.

## Acceptance checks

`evaluate_run` in `cutover_lab/ledger.py` turns the run directory into the verdict. The checks map one-to-one to the exercise requirements:

- `every_produced_message_confirmed` and `deliveries_match_production`: every business id produced has exactly one broker ack and exactly one consumer delivery on one side, with no missing, extra or duplicated message.
- `target_block_notification_seen`: at least one NEW `blocked` and one `unblocked` event from publisher callbacks.
- `old_end_kept_confirming_during_block`: at least 10 OLD acks whose confirm monotonic timestamp falls inside the merged NEW block interval.
- `new_confirms_before_recovery_attributed` and `new_confirms_after_recovery_attributed`: at least 10 NEW acks strictly before the block start and at least 10 strictly after the unblock end, each with its own `msg_id`, delivery tag, peer and timestamp in `receipts-peer-*.jsonl`.
- `pending_memory_under_12mib_per_process`: every `mem-peer-*.json` reports `pending_peak_bytes` below `12 * 1024 * 1024`. The design caps each side at 512 outstanding messages and 4 MiB charged bytes; at the default 512-byte body the message cap binds first and the accounted pending peak is a few hundred KiB per process. The report also records `ru_maxrss` for context; Python's interpreter baseline makes total RSS unsuitable as the pending-memory measure.
- `publisher_processes_exited_zero` and `no_publish_errors`: all independent publisher processes exit 0 and no publish error event is recorded.

## Evidence files

- `produced-peer-<n>.jsonl`: one record per generated business message with its stable `msg_id`, sequence, cutover epoch and intended side.
- `receipts-peer-<n>.jsonl`: one record per broker `Basic.Ack`/`Basic.Nack`, carrying the actual confirming side, AMQP delivery tag, confirm timestamp, block state at confirm and latency. This is the traceable attribution of real confirms before and after recovery.
- `events-peer-<n>.jsonl`: blocked, unblocked, ready, reopen, publish-error and lifecycle events.
- `stats-peer-<n>.jsonl`: per-second queue depths and pending byte counts for both sides, matching the `[QUEUE]` lines on the terminal.
- `mem-peer-<n>.json`: per-process RSS peak and bounded-window pending peak.
- `deliveries-old.jsonl` and `deliveries-new.jsonl`: verifier consumer records.
- `timeline.json`: schedule, endpoint coordinates, injector/purge milestones and worker exit codes.
- `verdict.json`: the full check list and aggregated counts.

## Design invariants

The pending registry keys confirm tags per side; `on_publish` learns the tag on the Pika IOLoop thread and the confirm callback resolves it on the channel worker thread, so the window release is driven by real broker confirmations rather than by send completion. A blocked side is excluded from routing before window acquisition, so the producer never grows an unbounded queue toward the blocked target; the cap turns the stall into bounded back-pressure. Messages already accepted by the blocked NEW side stay in its bounded registry and are settled by the post-recovery acks, which is what gives the pre/post-recovery attribution its meaning. Connection loss fails the affected pending items back into the process retry deque under the same `msg_id`; the clean scenario does not exercise that path because the controlled block is short and does not close connections.

## Tests

The pure logic has no broker dependency:

```sh
.venv/bin/python -m pytest tests/unit/cutover_lab_tests.py -o addopts='' -q
```

They cover window blocking and byte accounting, single and multiple confirm resolution, the side-selection policy, and verdict aggregation for a complete run plus missing-confirmation, memory-breach and missing-attribution failures.
