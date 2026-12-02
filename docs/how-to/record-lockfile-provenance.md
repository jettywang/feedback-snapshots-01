# Record lock file provenance

`pip-compile` can write a source record next to the lock file. The record is
an offline-checkable JSON document which answers why each pinned requirement
entered the lock: which source declaration named it, which dependency edges
were actually traversed, and which distribution file was selected.

```console
$ pip-compile --provenance requirements.in
```

This writes `requirements.txt.provenance.json` and adds one comment to the
lock file:

```text
# source receipt: requirements.txt.provenance.json
```

Use `--provenance-file PATH` to choose a different record path. When the
output is written to stdout, `--provenance-file` is required.

## What the record contains

- `sources`: the declarations which named the pin, including the input file
  and line (`-r requirements.in (line 2)`), whether it was a constraint, and
  its marker. Multiple declarations may support the same pin.
- `edges`: the dependency edges that were traversed while resolving, keyed
  by the required project. Each edge names its parent and says whether its
  marker applied in this environment.
- `candidates`: the selected version and the candidate file the index offered
  for it, so the chosen distribution can be checked without network access.
- `not_applicable`: declarations whose marker did not match this environment
  (for example `python_version < "3.0"`). These are recorded explicitly and
  are never counted as support for a pin.
- `prior_lock`: what happened to the previous lock file. A previous lock
  with no source receipt is marked `unverified`; its pins are not reported as
  adopted. If the previous compile's input file is gone, the reason is
  recorded under `missing` instead of being guessed.
- `missing`: source files, receipts or dependency edges which could not be
  checked offline. Their absence is reported; the compile is not described
  as fully traced.

## Verify a lock file offline

```console
$ pip-compile --verify-provenance
```

`--verify-provenance` prints a JSON report and exits non-zero when the lock
does not match the record or when evidence is missing. Each pin in `items`
carries the source declarations, the dependency paths which reach them, and
the candidate origin. `source_paths()` only follows edges whose marker was
applicable; an inapplicable marker cannot support a pin.

To check a specific lock file:

```console
$ pip-compile --verify-provenance --output-file requirements.txt
```
