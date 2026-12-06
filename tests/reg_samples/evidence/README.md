# Synthetic evidence-descriptor fixtures

These fixed files back `tests/test_evidence.py`. They are derived once from the
committed `tests/reg_samples/issue22.hive` (an 8192-byte synthetic SYSTEM-style
hive) by editing only REGF header fields, then recomputing the REGF checksum
(XOR of dwords over the first 0x200 bytes). No generator or mutation runs
during the tests; none of the files contains data collected from a Windows
installation.

| File | Bytes | Internal name (offset 0x30) | Read state | SHA-256 |
| --- | ---: | --- | --- | --- |
| `case-A-system.hive` | 8192 | `\??\C:\config\SYSTEM` | `CONFIRMED` | `b3759aa0cca003c6fd223a500111280b01a241efd11833ed74e7d5d673bb7fe5` |
| `case-B-system-same-name.hive` | 8192 | `\??\C:\config\SYSTEM` | `CONFIRMED` | `1e62549aea658328c8036cca439ab1dbe243b60e7f46426ae1447a8a74e331ca` |
| `unknown-name.hive` | 8192 | empty | `UNKNOWN_TYPE` | `8c07023d99090b354194b319264762a3107e2e5d0614f03368de64e8ca5db11e` |
| `truncated.hive` | 6000 | `\??\C:\config\SYSTEM` | `INCOMPLETE` | `d29092a4aa189c0b5987cb3c12e73836402b57d236e6a637537e9de6a6330a00` |
| `garbage.bin` | 119 | none (no REGF signature) | parse failure | `3e24edc41c473a1cc1a811961a390d4841f89ea370634171e8454a92f27e0c3f` |

## Relationships

- `case-A-system.hive` and `case-B-system-same-name.hive` share the same
  internal name and therefore resolve to the same `HiveType.SYSTEM`, but
  `case-B` differs by a single flipped byte at absolute offset `0x1500` (inside
  the HBIN data region, outside the checksummed header), so their material
  hashes differ.
- `unknown-name.hive` is byte-identical to `issue22.hive`; its empty internal
  name maps to `HiveType.UNKNOWN`, exercising the `UNKNOWN_TYPE` state on a
  complete file.
- `truncated.hive` is the first 6000 bytes of `case-A-system.hive`. The REGF
  header remains intact, but the declared region (`0x1000 + hbins_size`, i.e.
  8192 bytes) extends past the bytes actually read, so it is `INCOMPLETE`.
- `garbage.bin` has no `regf` signature and raises `ParseException`; the
  evidence descriptor built before the raise records the `INCOMPLETE` state.

## Pinned hashes

The SHA-256 values above are duplicated as `FIXTURE_SHA256` in
`tests/test_evidence.py`, which verifies each file before use. MD5 and SHA-1
expected values are computed in-test from the same pinned byte content.
