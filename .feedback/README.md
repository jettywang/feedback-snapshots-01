# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
BUNDLE_FROZEN=true .feedback/bundle-env install --quiet
.feedback/bundle-env exec ruby -Ilib .feedback/offline-test.rb
```

Measured on macOS in 0.950 seconds. Tests use local fixtures and require no external service.

## Visibility policy acceptance

The optional disclosure policy has a focused offline harness covering two
controlled histories (only a restricted field changed / only public fields
changed) on both a JSON column and a serialized text column:

```sh
sh .feedback/disclosure/run_local_check.sh
```

The script rebuilds a throwaway SQLite database, registers `:partner`,
`:archivist` (one authorized value), and `:name_only` policies, and checks
internal output, public output, hit counts and `from`/`to` behavior. It uses
the same local `sqlite3` gem cache as the other PaperTrail demos and needs no
network or external service.
