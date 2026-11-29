# Release Link Cache

An isolated release machine often keeps the link metadata from the last
delivery while a new layout is being rolled out. The new layout may narrow
which functionaries are authorized to sign a step, so some previously valid
links must be re-confirmed, while unchanged evidence should remain usable.

`in_toto.releasecache` provides an offline cache for this handover.

## Guarantees

- Cached link files are stored byte-for-byte and are never modified, rewritten
  or deleted. A SHA-256 of the received bytes is recorded as the integrity
  anchor, so out-of-band changes are detected as `tampered-bytes`.
- A side-car index (`.release-cache.index.json`) binds every link to
  - the content id of the layout that was approved when the link arrived, and
  - the keyid of the functionary that actually signed it.
- Re-indexing against a newly approved layout re-evaluates every link. Links
  whose step was removed or whose signer is no longer authorized stay on disk
  but are marked stale, so on-call staff see immediately what needs
  re-confirmation. Links that still satisfy the new layout stay `current`.
- Historical verification can re-check the cached links against any earlier
  layout, reproducing the decision from the premises that were valid at the
  time, without mutating the live index.

## Link states

| Status | Meaning |
| --- | --- |
| `current` | Usable under the currently bound layout. |
| `stale-step-removed` | The link's step no longer exists in the layout. |
| `stale-signer-unauthorized` | The actual signer is no longer authorized. |
| `unverified-signature` | The signature cannot be verified; evidence retained. |
| `tampered-bytes` | The cached file's hash no longer matches the index. |

## Example

```python
from in_toto.releasecache import ReleaseCache

cache = ReleaseCache("/var/lib/release/cache")
cache.add_link("incoming/build.alice.link", layout_v1)

# A new, narrower layout is approved
usable, reconfirm = cache.reindex(layout_v2)

# Reproduce the historical decision against the old premises
historical = cache.verify_against_layout(layout_v1)
```

## Offline deployment drill

`examples/release_cache_drill.py` is a fully offline, self-contained drill
over two layout generations. It uses the repository test keys and writes, to
an output directory, the signed layouts, the byte-preserved link cache, the
index after each generation, human-readable audit reports, and a JSON
summary. It covers a half-finished update, changed signer eligibility, and
unchanged content that stays usable:

```sh
python examples/release_cache_drill.py release-cache-drill
```
