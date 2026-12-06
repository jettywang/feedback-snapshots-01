# Synthetic RegLink review fixtures

These fixed files preserve the exact output of `generate_fixtures.py` in this
directory at the revision that introduced them. The generator was run once per
file. No generator or file mutation runs during the tests. Each file contains
only synthetic headers and zero padding; none contains data collected from a
Windows installation.

The fixtures exercise `Registry.RegistryLink`, which follows RegLink values
across the materials an investigator explicitly registers. Two of the hives
are target materials placed at the same local path: both carry the internal
hive name `\??\C:\Windows\config\TARGET`. Only the registered one may be used
for a review.

| File | Bytes | Role | SHA-256 |
| --- | ---: | --- | --- |
| `source.hive` | 8192 | holds the source link value | `dae83f160937e6e1de47137c6fe1684a10c7a90abeded18db9f6633dc2271f00` |
| `target-a.hive` | 8192 | registered target: link resolves | `2bc3266da7613d0248e9125bee5bef367ae6f747b5e00b523c21b8e1ea26c46c` |
| `target-b.hive` | 8192 | same-path target: link loops | `f2649446d15a7a440721edda888f058b84d94a131ed2ff9ea607b9078a4131b2` |

## Layout

Offsets below are absolute file offsets; stored cell pointers are relative to
the HBIN base at `0x1000`. Integers are little-endian. All three files share
one shape: a REGF header at `0x0` (root cell pointer at `0x24`, hive-bin size
`0x1000` at `0x28`, valid XOR checksum at `0x1FC`), a single HBIN at `0x1000`,
allocated NK/LF/VK/data cells from `0x1020`, and one free cell covering the
rest of the HBIN.

- `source.hive`, hive name `\??\C:\Cases\source.hive`. Root key `SOURCE` with
  subkeys `Link` and `TARGET` (one `lf` list).
  - `Link\Next` is a RegLink (`vk` type `0x6`) value whose data cell holds the
    UTF-16LE string `TARGET\Link`: a link into a material the investigator
    must register.
  - `TARGET\Link\Next` is a RegSZ decoy reading
    `wrong-value-from-current-host`. A resolver that wrongly falls back to
    the current host hive would return this value instead of reporting the
    target as unknown.
- `target-a.hive`, hive name `\??\C:\Windows\config\TARGET`. Root key `TARGET`
  with subkey `Link`; `Link\Next` is RegSZ `final-value-from-target-a`, so a
  review that registers this material resolves cleanly.
- `target-b.hive`, same hive name as `target-a.hive`. Root key `TARGET` with
  subkey `Link`; `Link\Next` is a RegLink back to `SOURCE\Link`, so the same
  review detects a loop (`SOURCE\Link\Next` → `TARGET\Link\Next` →
  `SOURCE\Link\Next`).

## Limitations

These are minimal synthetic hives, not captures from a real system: one HBIN
of `0x1000` bytes, zeroed timestamps, no security records, no volatile
subkeys. The RegLink targets use the `<material>\<key path>` convention
documented in `Registry/RegistryLink.py`; real Windows hives may store link
targets with `\REGISTRY\...` prefixes, which the resolver strips before
matching.

## Run and inspect

From the repository root, with project dependencies installed:

```sh
sha256sum testing/reg_samples/registry_link/*.hive
PYTHONPATH=. python -m unittest discover -s tests -p 'test_registry_link.py' -v
```

On macOS, use `shasum -a 256` instead of `sha256sum` if needed. The tests
check these hashes before parsing, so any change to the bytes fails loudly.
To regenerate the files (which changes nothing unless the generator changed),
run `PYTHONPATH=. python testing/reg_samples/registry_link/generate_fixtures.py`
and update the hashes here and in `tests/test_registry_link.py`.
