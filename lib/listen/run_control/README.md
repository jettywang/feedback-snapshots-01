# Listen::RunControl

Runtime updates to the file-monitoring **include list** with explicit rule
generations, deterministic draining, and emergency pause.

The model follows the two real checkpoints in the Listen pipeline:

| Checkpoint | Listen counterpart | Responsibility here |
| --- | --- | --- |
| **A — ingest** (`IngestGate`) | `Listen::Change#invalidate` asking the `Silencer` before queueing | Judge an event against the *current* `RuleGeneration`, reject non-matching files, and stamp the accepted event with that generation + batch id |
| *pending queue* (`PendingQueue`) | `Listen::Event::Queue` | Park admitted events while the operator changes rules; no threads, just an array so events can be inspected at the boundary |
| **B — dispatch** (`DispatchGate`) | `Listen::Event::Processor#_process_changes` right before `config.call` | Last gate before the public callback; drain approved batches or drop quarantined ones |

## Rule generations

Every include-list update publishes an immutable `RuleGeneration`
(`g1`, `g2`, ...). An event keeps the generation it was admitted under for its
whole lifetime, and shares a `batch-gN` id with every event ingested under that
generation. Re-applying an identical include list is a no-op. This is what lets
the on-call engineer distinguish events received before a rule change from
events received after it.

## Two trajectories

- **Normal switchover** (`Controller#update_rules(includes, mode: :normal)`):
  already-approved old batches stay approved and drain at checkpoint B, in
  arrival order, alongside events judged under the new generation.
- **Emergency pause** (`mode: :emergency`): the batches parked at the moment of
  the change are recorded as *affected* and quarantined. At checkpoint B their
  public callbacks are dropped (and audited); other events stay parked. On
  `#resume`, any still-parked quarantined events are purged so an old batch can
  never leak, and ordinary directory/file changes then deliver under the
  current rules.

All decisions are written to an `Audit` trail timestamped by a `FakeClock`, so
the ordering *event received → rule changed → callback published* is fully
reproducible without wall time or background threads.

## Run

```sh
# narrative demo: drain vs. emergency pause vs. resume purge
ruby -Ilib demo/run_control_demo.rb

# specs (the feedback bundle omits coveralls, so spec_helper is bypassed)
.feedback/bundle-env exec rspec -Ilib -Ispec --options /dev/null \
  -r listen/run_control spec/lib/listen/run_control_spec.rb
```
