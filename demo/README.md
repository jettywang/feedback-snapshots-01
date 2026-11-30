# Partial readability drill

Two monitored config subtrees: `alpha` stays readable and keeps producing
incremental events, while `beta` is temporarily unreadable (maintenance).
The drill shows what the duty program can prove while `beta` is frozen and
what is reconciled once it recovers.

It runs on the real Listen pipeline
(`Listener` -> `Change`/`Event` -> `Directory`/`File` -> `Record`); only the
filesystem error is injected, through `Listen::Filesystem`.

## Run

```sh
BUNDLE_GEMFILE=.feedback/Gemfile BUNDLE_PATH=.feedback/vendor \
  BUNDLE_DISABLE_SHARED_GEMS=true bundle exec ruby -Ilib demo/partial_readability_demo.rb
```

Or without bundler, if the gems are on the load path:

```sh
ruby -Ilib demo/partial_readability_demo.rb
```

The drill is deterministic: it drives `Directory.scan` directly (the same
recursive scan the polling adapter performs) instead of relying on real-time
polling.

## What to look at

1. **BASELINE** - both trees readable, `complete=true`, all files recorded.
2. **MAINTENANCE** - `beta` enumeration denied:
   - `complete=false`, `unreadable=["beta"]` (and `beta/secrets` once its
     own scan is attempted);
   - the record still holds the **pre-outage** `beta/db.yml` and
     `beta/secrets/token.yml` metadata - they are not reported as removed;
   - `alpha` keeps producing confirmed `modified` / `added` events;
   - changes inside `beta` are not reported yet (nothing is guessed).
3. **RECOVERY** - `beta` readable again:
   - `Directory.scan` re-reads the subtree under the same approved root;
   - one `modified` event for `beta/db.yml` and one `added` for
     `beta/secrets/extra.yml` (relative to the pre-outage snapshot);
   - `complete=true` again.
4. **COVERAGE LEDGER** - the outage window is still visible:
   `opened_at`/`closed_at`, `exception`, `closed_by=:readable`.

## Where this lives in the library

| Behavior | Code |
| --- | --- |
| unreadable subtree detection, gap ledger, `coverage` | `lib/listen/record.rb` |
| keep/incremental/scan handling of unreadable subtrees | `lib/listen/directory.rb` |
| unreadable file metadata does not become a removal | `lib/listen/file.rb` |
| injectable filesystem boundary | `lib/listen/filesystem.rb` |
| per-root status exposed to the duty program | `lib/listen/listener.rb` (`coverage`, `complete?`) |
| error classification | `lib/listen/error.rb` (`Listen::Error.unreadable?`) |

## Duty-program contract

```ruby
listener.coverage
# => {
#   "/srv/config" => {
#     complete: false,
#     scanned: true,
#     unreadable_paths: ["archive"],
#     gaps: [
#       { path: "archive", opened_at: 1234.5, closed_at: nil,
#         reason: "Errno::EACCES: ...", exception: "Errno::EACCES" }
#     ]
#   }
# }
listener.complete? # => false
```

`complete` is false until every known subtree reads successfully. Once a
subtree recovers, its gap gets `closed_at`/`closed_by=:readable`, and
`unreadable_paths` no longer contains it - but the gap record stays, so the
maintenance window can still be accounted for.
