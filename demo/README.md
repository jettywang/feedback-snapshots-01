# Runtime request-logging configuration switch

A repeatable, transactional path for switching a running Rails process between
three request-logging configurations without restarting:

- `:native` — stock Rails logging only (`Rails::Rack::Logger` "Started" line plus
  the `ActionController`/`ActionView` log subscribers), no Lograge.
- `:dual` — keep the native Rails lines **and** emit one Lograge line.
- `:lean` — suppress the native Rails lines and emit only the Lograge line.

## Guarantees

1. **Atomic publish.** A configuration is built in a private staging area. Every
   registration step returns a teardown. Only when all steps succeed is a single
   immutable `Snapshot` swapped in as the active configuration.
2. **Partial failure keeps the old config.** If a step raises (or an injected
   failure fires), everything staged is torn down and the previously active
   configuration keeps serving requests. No half-registered config is ever
   visible and no notification listener leaks.
3. **One pipeline per request.** The `LogRuntime::Middleware` reads the active
   snapshot once when a request enters and pins it in `RequestStore`. A request
   that is already inside the controller when a publish happens finishes under
   the snapshot it started with — it can never pass through two different lean
   pipelines.
4. **Revert restores native Rails.** `revert` detaches the gating Lograge
   subscribers and restores the framework subscribers captured at boot. The
   framework restore converges on exactly one subscriber, so repeated
   publish/revert cycles never stack callbacks.

## Components

- `log_runtime/snapshot.rb` — immutable per-request logging description.
- `log_runtime/manager.rb` — mutex-guarded transactional publish/revert and
  partial-failure rollback.
- `log_runtime/coordinator.rb` — turns a desired mode into ordered,
  tear-down-able registration steps against ActiveSupport notifications.
- `log_runtime/middleware.rb` — pins the active snapshot for one request.
- `log_runtime/gating_subscriber.rb` — Lograge subscriber that emits only when
  the pinned snapshot asks for Lograge output, using the snapshot's formatter.
- `log_runtime/gating_rack_logger.rb` — Rack logger that honours lean mode for
  the "Started" line while keeping instrumentation balanced.
- `log_runtime/native_log_gate.rb` — per-request gate suppressing native lines
  in lean mode.
- `log_runtime/native_baseline.rb` — captures and idempotently restores the
  stock Rails subscriptions.
- `application.rb` / `boot.rb` / `sink.rb` — minimal in-process Rails app with
  separate native, Lograge, and admin log sinks plus a slow endpoint.

## Run it

RSpec suite (status codes, per-sink entries, config state, callback counts,
partial-failure rollback, and in-flight crossing):

```sh
.feedback/bundle-env exec rspec -Ilib -Ispec/runtime --options /dev/null \
  spec/runtime/log_runtime_spec.rb
```

Readable end-to-end report with the same sequence as plain output:

```sh
.feedback/bundle-env exec ruby -Ilib -Idemo demo/run_verification.rb
```

The exercised sequence is: native → dual → a lean publish that fails after
partial registration → lean → repeated publishes (callback count check) → a
request parked in the controller across a dual→lean switch → revert to native.
