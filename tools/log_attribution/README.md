# Security log attribution archive

This directory is a reproducible answer to: *"the archive keeps one pre-compression text
file and two compressed products; which object actually contains the security record?"*

Everything here is produced by Loguru's own file sink (`rotation=`, `compression=`) driven
by a frozen clock, then audited by parsing the objects back with `logger.parse()`.

## Layout

```
sample/archive/
  security.log                               raw tail, 08:10:00-08:19:00 UTC
  security.2026-11-23_07-50-00_000000.log.gz  normal product, 07:50:00-08:00:00 UTC
  security-2026-11-23-0800-transfer.log.gz    normal product, 08:00:00-08:10:00 UTC
  recovered/recovered-phase1.log.gz           truncated product, unreadable
```

The third object was renamed on transfer, so its name no longer matches its rotation
window. The gzip header still records the original member name, which is reported as
supporting evidence only.

`report-SEC-4731.json` is the checked-in audit result. It answers `SEC-4731` with
`security-2026-11-23-0800-transfer.log.gz` at `2026-11-23 08:07:00 UTC`
(`verdict: attributed`, `confidence: confirmed`).

`report-SEC-1722.json` is the counter-example: the record is not found in any readable
object, but the truncated product makes the answer `verdict: unknown`, not `absent`.

## Rules applied

- **Records decide ownership.** A name such as `..._07-50-00_...` is a clue about where a
  window *started*, not proof that a record is inside that object. `SEC-4731` sits in the
  08:00 product, while the similarly named `SEC-47311` in the 07:50 product is a different
  event and is never matched.
- **File times are not evidence.** All objects were produced at the same wall-clock
  moment; the recorded timestamps differ only because of the scripted clock.
- **Unreadable is not empty.** `recovered-phase1.log.gz` exists but stops inside the gzip
  stream. It is reported as `unreadable` with the range `07:40:00-07:50:00 UTC` kept as an
  *unknown* range. The report never downgrades it to "no event in this period".
- **Identity comes from the bytes.** Container type is decided by probing magic bytes
  before the extension: a real `tar.gz` saved as `foo.log.gz` is opened as a tar archive,
  and all Loguru compression formats (`gz`, `bz2`, `xz`, `lzma`, `zip`, `tar`, `tar.gz`,
  `tar.bz2`, `tar.xz`) are recognised. The embedded member name is supporting evidence
  only.

## Reproduce

```sh
.venv/bin/python -m tools.log_attribution.archive_gen \
    --output /tmp/log-attribution
.venv/bin/python -m tools.log_attribution.investigate \
    /tmp/log-attribution/archive --event SEC-4731
```

`archive_gen.py` is deterministic for the archive contents: the frozen clock and an
injected creation-time table replace the filesystem metadata that Loguru uses to name
rotated objects. Only the host-side `st_mtime`/`st_ctime` of the generated files vary, and
the report shows them for comparison only.

## Verdicts

| verdict | meaning |
| --- | --- |
| `attributed` | exactly one readable object holds the exact event |
| `conflicting` | several readable objects hold it (duplicate or copied archive) |
| `unknown` | no readable match, but an unreadable object leaves a gap |
| `absent` | every object is readable and none holds it |

`unknown` is the important one for operations: it is not a "no event in this period"
answer, it is a "this period cannot be confirmed from the available objects" answer.

The same behaviour is locked down by `tests/test_tools_log_attribution.py`.
