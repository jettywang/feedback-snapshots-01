# Version-file delivery scenario

End-to-end verification for the build-scoped version-file record refactor.
It builds one src-layout package through four real subprocess builds and
produces a provenance record that separates the three states the task asks
for:

1. **written** — a version file was generated at a phase/target of the build
   (including a staging directory of a build that later failed);
2. **packaged** — the same bytes were observed inside a wheel or a strict
   editable auxiliary tree (and, for the editable round, imported from a
   clean virtualenv);
3. **stale previous product** — a file left in the source tree by an earlier
   successful round that the current (failed) build did not rewrite.

## Scenario rounds

The generated fixture is a git repository with an src-layout package
`demo_delivery` (distribution `demo-delivery-pkg`), tagged per round:

| Round | Configuration | Build | Version | What is checked |
|---|---|---|---|---|
| `r1-legacy-write-to` | `write_to = "src/demo_delivery/_version.py"` | wheel | `v0.9.0` | Legacy entry writes the source tree at inference; the wheel carries `demo_delivery/_version.py`. |
| `r2-version-file-wheel` | `version_file = "src/demo_delivery/_version.py"` | wheel | `v1.0.0` | New entry; the `src/` prefix is stripped in `build_lib` and the wheel member is `demo_delivery/_version.py`. |
| `r3-editable-strict` | `version_file` | PEP 660 editable (`strict`) | `v1.1.0` | `build_py` stages into a temp build-lib; the file is linked into `build/__editable__.<name>-<tag>/`; a fresh venv installs the editable wheel and `import demo_delivery` reports `1.1.0` from the auxiliary tree. |
| `r3b-editable-compat` | `version_file` | PEP 660 editable (`compat`) | `v1.1.0` | The generated `.pth` points at `src/`; a fresh venv import reads `src/demo_delivery/_version.py`. |
| `r4-failed-after-staging` | `version_file` + `write_to_source=0` | wheel with an injected post-`build_py` failure | `v1.2.0` | The build exits non-zero after staging `build/lib/demo_delivery/_version.py` (`1.2.0`); no wheel is produced; the source-tree file still contains `1.1.0` from r3 and its hash is unchanged. |

The failure is injected by the fixture's env-gated `setup.py`
(`VF_FAIL_AFTER_WRITE=1`): a custom `bdist_wheel` runs `build_py`, asserts the
staged version file exists, then raises `VF_INJECTED_FAILURE`. It is a normal
expected build error (traceback + non-zero exit), not a harness crash.

## Running

The script is stdlib-only apart from the interpreter that has the editable
`setuptools-scm`/`vcs-versioning` installs (the repository `.venv`):

```sh
.venv/bin/python verification/version_file_delivery/run_scenario.py
```

Optional arguments:

- `--python /path/to/python` — interpreter for the build subprocesses
  (defaults to the interpreter running the script).
- `--root /path/to/root` — fixture and per-round logs/venvs root
  (defaults to `$TMPDIR/vf-version-file-delivery/<timestamp>`).

No network, `build`, or `pip` is required: builds are driven through
`setuptools.build_meta` directly, and editable imports are checked by
extracting the produced editable wheel into a freshly created
`python -m venv --without-pip` environment.

## Outputs

- `records/REPORT.md` — human-readable timeline, import checks, the
  three-way classification and every assertion result.
- `records/scenario-record.json` — full machine-readable record: per-round
  build result, the refactored ledger mirror
  (`SETUPTOOLS_SCM_VERSION_FILE_RECORD`), wheel member hashes/content, disk
  snapshots and import probes, plus the classification buckets.
- `records/rounds/<round>/ledger.json` and `build.log` — per-round ledger
  sink copy and full build log.

The runner exits `0` only when all acceptance assertions pass. The committed
`records/` directory contains the result of the last run in this workspace.
