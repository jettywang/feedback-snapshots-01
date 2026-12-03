# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
BUNDLE_FROZEN=true .feedback/bundle-env install --quiet
.feedback/bundle-env exec ruby -Ilib .feedback/offline-test.rb
```

Measured on macOS in 0.478 seconds. Tests use local fixtures and require no external service.

The scheduled-enqueue suite models the due-job handoff against an in-memory
fake store (no Redis), covering a failure before the write, a missing receipt
after the write, success, and reconciliation of the unknown result:

```sh
.feedback/bundle-env exec ruby -Ilib .feedback/scheduled-enqueue-test.rb
```

