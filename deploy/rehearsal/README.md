# Adapter upgrade rehearsal

This directory answers one deployment question without touching a device:

> After the device-adapter upgrade, which manager methods still fall inside the
> old interface approval, and which must be approved again?

It runs the real ncclient device handlers and the real manager operation
classes. The only replacement is the transport: a `RecordingSession` captures
what would have been sent, and `forbid_network()` turns any accidental socket
connect into an error.

## Run it

```sh
.venv/bin/python -m deploy.rehearsal --check
```

`--check` exits non-zero if the rehearsal attempts any network connection.
Outputs:

- `ADAPTER-UPGRADE-REHEARSAL.md` - the comparison and approval matrix
- `results/v1-run.json` - raw evidence from the old adapter
- `results/v2-run.json` - raw evidence from the candidate adapter
- `results/comparison.json` - per-operation facts, decisions and receipt replay

## Profiles

| File | Role |
| --- | --- |
| `configs/adapters-v1.json` | Old deployment: every sample uses the generic handler |
| `configs/adapters-v2.json` | Candidate: each sample resolves to its vendor handler |

Both profiles declare `transport.mode: offline` and `transport.connect: false`.
The loader refuses any profile that does not.

## Device samples

`samples/devices.json` lists nine samples drawn from `examples/vendor/`:

- Juniper MX / Junos
- Nokia SR OS
- Nokia SR OS with private candidate mode
- Alcatel-Lucent SR
- Cisco Nexus
- Cisco CSR1000v through the IOS-XE handler
- Three capability-gap variants: Junos without `:candidate`, SR OS without
  YANG 1.1 actions, and Alcatel-Lucent SR without `:writable-running`

Each sample carries a capability set. Those sets are the "设备未声明所需能力"
cases: the adapter is allowed to build a request, but the rehearsal must not
pretend the device approved the capability.

## What is compared

`samples/operations.json` is the probe catalog. For every sample and method,
the runner records:

- request category (`read`, `config-write`, `operation`, `exec`, ...)
- RPC root and full element path
- capability assertions made by `RPC._assert()` at runtime
- capabilities implied by datastores, URLs, `with-defaults`, `test-option`,
  `error-option` and vendor XML namespaces
- operation scope: source/target datastores, URLs, formats and options

The comparison classifies each operation:

| Decision | Meaning |
| --- | --- |
| Keep old approval | Read path and capability scope are byte-for-byte unchanged |
| Re-approve | Category, RPC root, payload, scope or required capabilities changed |
| Blocked | The candidate would rely on a capability the device does not declare |
| Not offered | Neither adapter exposes the method with these arguments |

Method names alone are never sufficient. For example, `commit` on Junos builds
`<commit>` under the generic handler but `<commit-configuration>` under the
vendor handler, and `commit` on SR OS gains an augmented `<comment>` element.

## Historical receipts

`receipts/` stores reply fixtures with the handler class that captured them.
The report shows two replays:

- **Pinned replay** - re-read the receipt with the capturing handler. This is
  the guarantee that history stays interpretable.
- **Candidate replay** - try the same bytes under the current candidate handler.
  A failure here means the new handler would need an explicit compatibility
  path before it can replace the old one.

The v1 receipt set is also replayed under the v2 profile, so the report shows
whether an upgrade would orphan previously captured evidence.

## Adding a sample

1. Add the sample and its capability profile to `samples/devices.json`.
2. Point `source_examples` at the vendor example it came from.
3. Add any vendor-only methods to `by_native_handler` in
   `samples/operations.json`.
4. Run `python -m deploy.rehearsal --check`.
