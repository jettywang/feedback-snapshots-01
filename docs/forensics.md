---
layout: default
title: Forensic Delivery Records
description: >-
  Optional, opt-in evidence ledger that records when each log event was created and enqueued,
  which appender it was sent to, when each write actually started, and which attempt was
  confirmed or failed - with a unique identity per event so identical messages never share a
  receipt.
---


**Contents**

* TOC
{:toc}

## Why forensic records

Semantic Logger is asynchronous: an application thread creates a `Log` and hands it to a queue,
and one or more background worker threads dequeue it and write it to the configured appenders.
When several appenders run with queues of their own, an event can be *created* in one order and
*delivered* (or acknowledged) in a different order, and a slow or failing destination can leave
earlier events unconfirmed while later ones are already processed elsewhere.

For security investigations ("which security event reached which backend, and was it saved?"),
text logs are not enough: two events may render the same message, and a merged display can make
them look like one record. The optional forensic ledger keeps an independent, identity-keyed
trail of the real pipeline boundaries without changing the logging order or behaviour.

Recording is **off by default**. Enabling it only adds in-memory observations at the existing
boundaries; it never reorders events, never changes appender calls, and any error inside the
recorder is swallowed so it can never interrupt logging.

## Enabling and querying

```ruby
require "semantic_logger"

SemanticLogger.enable_forensics!
# or: SemanticLogger::Forensics.enable!

logger = SemanticLogger["Security"]
logger.info("admin login failed", user: "alice")

# After a flush (or after waiting on the ledger), inspect the evidence:
SemanticLogger.flush

ledger = SemanticLogger.forensics
ledger.traces          # one Trace per Log event, in first-seen order
ledger.receipts        # one Receipt per [event, appender] segment
ledger.records         # the append-only timeline of boundary events
ledger.report          # a human-readable forensic report (String)

SemanticLogger.disable_forensics!   # stop recording; evidence is kept
SemanticLogger.reset_forensics!     # clear the buffer (recording stays enabled)
```

`SemanticLogger::Forensics` is the same ledger as `SemanticLogger.forensics`; the constant
`SemanticLogger::Evidence` is an alias for it. The ledger is thread-safe and intended as a
diagnostic buffer for an investigation or a test: clear it with `reset!` when starting a new
correlation window.

## Event identity, independent of message text

Every `SemanticLogger::Log` receives a process-unique `forensic_id` when it is created (also
available as `log.event_id` and `log.trace_id`). The id comes from a monotonic sequence on
ordinary threads; inside a signal trap, where Ruby forbids locking a mutex, it falls back to the
entry's own object identity. The id is never derived from the message, so two calls that log the
same text produce two distinct identities.

```ruby
logger.info("same security text")
logger.info("same security text")

# The two calls create two distinct Log objects; read their identities back from the ledger by
# exact message (or capture the Log objects with an `on_log` subscriber / in-memory appender):
traces = SemanticLogger::Forensics.by_message("same security text")
traces.map(&:id)          # => [12, 13] - distinct ids
traces.map(&:message)    # => ["same security text", "same security text"]
```

A `Trace` snapshots the event's identity fields (`id`, captured `message`, level, logger name,
`generated_at` from `Log#time`, and the first pipeline enqueue time on both the wall clock and
the monotonic clock). The stored text is a snapshot, so later mutation of the `Log` cannot rewrite
the evidence.

## The timeline and the acknowledgement segments

Each boundary crossing appends an immutable `SemanticLogger::Forensics::Event` with a sequence
number, a symbol kind, the event id, wall time (`at`) and monotonic time (`monotonic`, seconds),
and the target appender identity:

| Kind | Where it is recorded | Meaning |
| --- | --- | --- |
| `:generated` | `Log#initialize` | The event object was created on the calling thread (`Log#time`). |
| `:enqueued` | `QueueProcessor#log` | The entry was accepted into a queue: the main pipeline queue (layer `:pipeline`/`:sync`) or an individual `async: true` appender's own queue (layer `:appender`). |
| `:routed` | `Appenders#log` | The fan-out selected one registered appender for the event. |
| `:attempt_started` | `QueueProcessor#write_message` / `write_batch`, and the inline branch of `Appenders#log` | A worker is about to call the destination appender's `#log`/`#batch` - the moment a write **really begins**. |
| `:attempt_confirmed` | The same boundary after the appender call returns | The destination accepted the write (no exception): this is the acknowledgement. |
| `:attempt_failed` | The rescue around that call | The write raised, with the exception class and message; the pipeline's existing retry/back-off/discard logic is unchanged. |
| `:discarded` | `QueueProcessor#messages_failed` | The entry was discarded or counted failed without a confirmed write. |

A `Receipt` is the acknowledgement segment for **one event at one actual destination appender**,
keyed by `[event_id, appender_key]`. It holds the routing/start/confirm/failure timestamps and an
ordered list of `Attempt` records: the initial send and every retry or resend (for example after a
destination failure that `#wrote_nothing?` reports). A retry of one event appends an attempt to
that event's own receipt only; a late result can never update another event or another appender.

When an appender is added with `async: true` (or `batch: true`), the registered entry in
`SemanticLogger.appenders` is an `Appender::Async` proxy. Routing is recorded against the proxy,
but the receipt is keyed to the **wrapped appender** that its worker thread actually writes to, so
the hand-off into the proxy queue (`:enqueued` on the appender layer), the real write start, the
failure and the later recovery all land on the same receipt. Inline appenders (the default when
`async:` is not given) are written on the main processor worker and get their start/confirm
bracketed directly in `Appenders#log`.

Query helpers:

```ruby
ledger.receipt(event_id, appender)          # appender object, its proxy, object_id key, or name
ledger.receipts_for(event_id)               # every destination receipt for one event
ledger.timeline(event_id: id)               # that event's boundary events
ledger.timeline(kind: :attempt_failed, appender: flaky)
ledger.by_message("identical text")         # every distinct event with that exact text
ledger.wait_for(timeout: 10) { ledger.receipt(id, appender)&.confirmed? }
ledger.report                               # formatted timeline + receipts
```

All query methods return snapshots (arrays/objects are safe to read from any thread). `wait_for`
blocks on the ledger's condition variable until the predicate is true or the timeout elapses, so
tests and diagnostics can wait on evidence instead of sleeping.

## Verifying a block, a failure and recovery

`test/forensics_test.rb` in the repository is the executable acceptance scenario. It uses two
synchronised in-memory appenders - no wall-clock sleeps for the coordination points:

- A **blocking appender** signals when its `#log` is entered and waits on a gate before storing the
  entry. The test logs one event, waits for the entry signal, and asserts the receipt is
  `:in_progress` with a start timestamp and no confirmation while the appender's store is still
  empty (the "really started, not yet saved" window). It then opens the gate and waits for the
  confirmed receipt and the stored `Log`, checking that enqueue precedes start on the monotonic
  clock and that the timeline order is `generated -> enqueued -> routed -> attempt_started ->
  attempt_confirmed`.
- A **flaky appender** raises a fake destination failure on the first write of the repeated
  message and answers `#wrote_nothing?` with `true`, so the pipeline holds the entry and resends it
  after its back-off (the test stubs only the back-off wait to keep the run fast; the retry
  mechanism is the real one). Two events with the same message are logged; the first shows
  attempts `[:failed, :confirmed]` with the fake error class and a later confirmation timestamp
  (recovery), while the second is confirmed on its first attempt. The two traces have distinct
  ids and separate receipts, and an earlier event already confirmed at the same appender is
  sequenced before the failure - independent evidence for content processed before the exception.

Run it with the pinned local bundle:

```sh
.feedback/bundle-env exec ruby -Ilib -Itest test/forensics_test.rb
# or, in synchronous processor mode:
LOGGER_SYNC=1 .feedback/bundle-env exec ruby -Ilib -Itest test/forensics_test.rb
```

When writing your own gate appender, signal the "started" latch as the first action inside
`#log` (the ledger's `:attempt_started` is recorded immediately before the call), and keep the
gate outside any ledger lock: the recorder never holds its lock while an appender writes, so a
blocked destination cannot block recording. Filter gate behaviour on the test's own marker text,
because test harness reporters (and other loggers) may emit ambient events that flow through the
same appenders.

## Safety and scope

- Opt-in only: with recording disabled the pipeline performs one cheap flag check per boundary and
  no ledger is allocated by the hooks.
- The recorder is observability-only: every hook rescues errors and never raises into the logging
  path; the existing queue, retry, back-off, discard, flush and fork behaviour is untouched.
- The buffer is in process memory and unbounded until `reset!` (use it for a focused investigation
  or test). It does not write to disk and is not a replacement for durable audit storage.
- The evidence records timestamps and exception metadata, not new payload redaction rules; the
  existing `SemanticLogger.sensitive_keys` redaction still runs once before any appender writes.
