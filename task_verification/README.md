# FB-20261209-SS-B30 — header-separated container boundaries

## Problem

`MessagePack::Unpacker#read_array_header` / `#read_map_header` consume only the
container header and hand the element loop to the caller:

```ruby
n = unpacker.read_array_header
n.times { record(unpacker.read) }
```

The header size is known up front, but each member is a full MessagePack value
that may itself be a nested container. When an inner member is truncated
(e.g. an inner array header declares 3 elements but only 2 are present),
`Unpacker#read` returns `PRIMITIVE_EOF` from the C parser.

The C read loop already keeps the partially built container stack on EOF
("the parsing may be resumed"), but the Ruby error wrapper
`raise_unpacker_error` unconditionally called `msgpack_unpacker_stack_rewind`,
which reset the stack depth to the floor. The half-built inner container was
therefore discarded while the buffer bookmark and the cached head byte stayed
in place. If the stream continued (missing bytes arrive later, or the same
unpacker is driven further), the trailing bytes were interpreted as fresh
top-level objects — the half inner member silently shifted every later element
boundary. The caller's fixed-count loop could then record the outer array as
fully read and only surface wrong values several ledger entries later.

`msgpack_unpacker_skip` had the same inconsistency: its EOF path freed the
stack outright, unlike `msgpack_unpacker_read`.

## Fix

- `ext/msgpack/unpacker_class.c`: `raise_unpacker_error` rewinds the partial
  stack only for non-EOF protocol errors (invalid byte, unexpected type,
  stack too deep, …), which are terminal for the object being parsed. On
  `PRIMITIVE_EOF` the parse state — partial container stack, buffer position
  and head bookmark — is preserved so truncation is a single, explicit,
  resumable terminal state (`EOFError: end of buffer reached`).
- `ext/msgpack/unpacker.c`: `msgpack_unpacker_skip` keeps the stack on EOF,
  matching `msgpack_unpacker_read`, so skip/read/header entry points share the
  same boundary semantics.

No new allocations or hot-path branches were added to successful reads; the
new branches live only on the error paths.

## Verification

Build the extension (the environment uses the bundled Ruby 3.3 gems):

```sh
(cd ext/msgpack && /opt/homebrew/opt/ruby@3.3/bin/ruby extconf.rb && make -j4)
cp ext/msgpack/msgpack.bundle lib/msgpack/msgpack.bundle
```

Acceptance probe (161 assertions: complete-container equivalence for array and
map header delivery vs whole read across fix/16/32 widths and concatenated
documents; truncation/invalid-byte terminal errors with delivered counts and
true remaining position; independence via fresh unpacker and `reset`;
cut-by-cut resume with exact boundaries):

```sh
bash .feedback/ruby-env.sh task_verification/acceptance.rb
# -> ACCEPTANCE PASS: 161 checks, 0 failures   (log: acceptance-fixed.log)
```

Against the pristine baseline bundle (`msgpack-pristine.bundle`, loaded via
the `shadow-pristine` load path) the same probe reports 34 boundary failures in
the resume/cut matrix (`acceptance-pristine.log`), proving the probe catches
the regression.

RSpec regression suite (new file plus the full MRI scope):

```sh
bash .feedback/ruby-env.sh -S rspec -I lib spec/cruby/header_item_boundary_spec.rb
bash .feedback/ruby-env.sh -S rspec -I lib spec/{,cruby/}*_spec.rb
# -> 481 examples, 0 failures, 1 pre-existing pending
```

Performance A/B (interleaved pristine vs fixed, small legal nested objects,
median ops/s, 7 rounds):

```sh
bash task_verification/bench_ab.sh   # -> bench-interleaved.jsonl, bench-ab-summary.txt
```

RSS on the error branch (separate Ruby children measured with wait4 rusage;
fixed vs pristine identical workload, plus a 20k/100k/200k sweep):

```sh
/usr/bin/python3 task_verification/memory_rss.py
# -> memory-rss.jsonl, memory-rss.txt, memory-rss-run.log
# patch overhead fixed-vs-pristine: about 0 MiB (well under 8 MiB)
```

## Artifacts

- `acceptance.rb` — standalone contract probe (exit 0 only when all checks pass).
- `acceptance-fixed.log` / `acceptance-pristine.log` — fixed vs baseline runs.
- `msgpack-pristine.bundle` / `msgpack-fixed.bundle` — built extensions for A/B.
- `shadow-pristine/msgpack/msgpack.bundle` — load-path shadow for baseline runs.
- `throughput.rb`, `bench_ab.sh`, `bench-interleaved.jsonl`, `bench-ab-summary.txt`.
- `memory_probe.rb`, `memory_rss.py`, `memory-rss.jsonl`, `memory-rss.txt`.
- `rspec-mri.log`, `rspec-gc-stress.log`.

## Measured results (this machine, Ruby 3.3.12 / arm64)

- `acceptance.rb` on the fixed extension: **161 checks, 0 failures**
  (`acceptance-fixed.log`). On the pristine baseline bundle the same probe
  fails 34 resume/boundary checks (`acceptance-pristine.log`).
- `spec/cruby/header_item_boundary_spec.rb`: **13 examples, 0 failures**.
- Full MRI scope `spec/{,cruby/}*_spec.rb`: **481 examples, 0 failures,
  1 pre-existing pending** (`rspec-mri.log`). The new spec's 13 examples also
  pass under `GC.stress` (`rspec-gc-stress.log`).
- Randomized cut fuzz: 40 nested containers x every byte cut = **4065 resume
  positions, 0 mismatches** (`fuzz-resume.log`).
- Throughput interleaved A/B (median ops/s, fixed / pristine):
  - run 1 (5 rounds x 100k): small map header+items 0.937, nested array
    header+items 1.003, whole unpack 1.003 (`bench-ab-summary-run1.txt`).
  - run 2 (9 rounds x 200k, machine under parallel-job load): 1.093 / 1.020 /
    0.977 (`bench-ab-summary.txt`). Worst observed retention is 0.937, above
    the 0.90 gate; the successful-read hot path is unchanged by the patch.
- RSS via `wait4` peak RSS (`memory-rss.txt`): fixed vs pristine on the same
  100k error-branch workload differs by **-0.41 MiB** (patch overhead ~0,
  limit 8 MiB). Absolute peaks (~41 MiB) are Ruby VM + fresh-unpacker churn
  high-water and track the baseline build exactly; the error branch shows no
  per-object retention difference between fixed and pristine.
