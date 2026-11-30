# Action Cable / Lograge missing-line review

`action_cable_lograge_audit.rb` reproduces, in memory, the three reasons a
security review may fail to find a Lograge line for an Action Cable
notification. It loads the Lograge source from `lib/` directly, attaches the
real `Lograge::LogSubscribers::ActionCable`, and feeds it synthetic events via
`ActiveSupport::Notifications`. Nothing listens on a socket and no Rails app
is booted.

## Run

```sh
GEM_HOME=.feedback/vendor/ruby/4.0.0 \
GEM_PATH=.feedback/vendor/ruby/4.0.0 \
  ruby tools/security-review/action_cable_lograge_audit.rb
```

Exit status is `0` only when every assertion in the final section passes, so
the run can be repeated or diffed in CI.

## What each history proves

| History | Event | Direct evidence in the run | What a missing Lograge line means |
| --- | --- | --- | --- |
| A ignored | `perform_action.action_cable`, `ChatChannel#speak` | `Lograge.ignore?` is `true`; no Lograge line; the independent audit subscription still records the event | Suppressed by `ignore_actions`/`ignore_custom` **after** dispatch, not evidence that the backend skipped processing |
| B another subscription | `perform_action.action_cable`, `ChatChannel#typing` | two listeners on the fanout; Lograge emits its line; the audit subscription also receives the event | Multiple in-process subscribers exist; another sink may hold the record, so one log file cannot prove non-processing |
| C unconfirmable | `transmit.action_cable` | Lograge is absent from the listener list because `ActionCable` defines no `transmit` handler; audit subscription still receives it | Lograge cannot confirm or deny processing; verify upstream (Redis pub/sub, adapter, socket traces) instead |

## Gaps left for operations

- The deployed `ignore_actions` / `ignore_custom` contents must be read from
  the running initializer or `Lograge.ignore_tests` in a production console.
- Every non-Lograge subscriber returned by
  `ActiveSupport::Notifications.notifier.all_listeners_for` needs its own sink
  checked.
- `Lograge::SilentLogger` replaces the native Action Cable logger
  (`lib/lograge/rails_ext/action_cable/server/base.rb`), so absence of native
  framework lines is expected regardless of whether work happened.
- Only `perform_action`, `subscribe`, `unsubscribe`, `connect`,
  `disconnect` have Lograge handlers; any other event name is unconfirmable
  from this log.
