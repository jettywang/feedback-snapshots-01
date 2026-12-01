# Review what a shared constraint actually changes

A pin file can look identical for two applications while only one of them
actually inherits a new constraint. Before changing a shared constraint set,
compile each application with a review trace, then compare lock text with
effective scope.

## Compile with a review trace

`pip-compile` records a machine-readable trace when you pass
`--review-trace`. The trace is written next to the output and does not affect
the compiled file.

```console
$ pip-compile --review-application app-a \
    --review-trace app-a/trace.json \
    --review-output app-a/review.txt \
    requirements.in --output-file requirements.txt
```

The trace records:

- the normalized pin text and its SHA-256 digest;
- every declaration that entered the compile, whether it came from a source
  file, a project declaration, `-c/--constraint`, `--upgrade-package`, or an
  existing lock seed;
- the exact entry point, including file and line for `-r`/`-c` lines, and the
  config key for a constraint list supplied through
  `[tool.pip-tools].constraint`;
- whether the declaration's marker matched the requested extras;
- a content digest for every local file that supplied a declaration;
- the pin, if any, and whether the resolved pin inherited that declaration as
  a source.

## Compare with `pip-compile-review`

```console
$ pip-compile-review --trace app-a/trace.json --trace app-b/trace.json
```

The output has four sections:

1. **Lock file text** — hashes the normalized pin lines and warns when two
   applications have byte-identical normalized text.
2. **Effective scope** — for every declaration, prints the entry point,
   condition, resulting status, and the reason. Statuses include
   `applied`, `inert-no-pin`, `inactive-condition`,
   `conflict-not-applied`, and `seed-satisfied`.
3. **Shared constraint coverage** — groups constraint entries by their actual
   path and content digest, so two applications with a file of the same name
   but different contents are reported as separate entries. It states which
   applications are covered, which have the entry but did not apply it, and
   which are outside its scope. If an entry covers only one application, it
   prints a `pip-compile` command that re-runs each remaining application
   against the shared entry with a fresh trace.
4. **How to verify the remaining applications** — lists declarations in
   identical-lock applications whose status is not applied, so the reviewer
   can distinguish "same text because the pin was already there" from
   "same text because the constraint really applied".

## What identical text does not prove

Identical pin text can come from different declarations:

- a constraint that matched a pin the resolver would have chosen anyway
  (`covered-by-coincidence`);
- a constraint whose package is not part of this application at all
  (`inert-no-pin`);
- a constraint whose marker did not match (`inactive-condition`);
- the same requirement text arriving through two separate files
  (`duplicate entries` in the condition column).

The trace keeps each entry separate, and `pip-compile-review` reports the
application that actually inherited each entry. Entries are identified by path
and content digest, so the same filename in two projects is not treated as one
shared declaration. For approval, attach the trace and the rendered review
file to the change, not only the lock text.

## Exit status

`pip-compile-review --fail-on-uncovered` exits with status 2 when a shared
constraint entry covers fewer applications than the set under review. This is
suitable for a CI gate before rolling out a shared constraint set.

`pip-compile-review --json` emits the same information for approval automation.

## Scope of the comparison

The trace records the environment markers active at compile time
(implementation, Python version, platform) and the requested extras. A
marker-gated declaration that did not match is reported as
`inactive-condition`; it would need a separate compile in the matching
environment to be reviewed. Index contents are not captured beyond the
resolved pins, so compare traces produced against the same index and
`--find-links` set.
