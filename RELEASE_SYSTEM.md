# Release System

Towncrier-based release system for the setuptools-scm monorepo.

## Components

- `towncrier-fragments` version scheme: Determines version bumps from changelog fragment types
- `changelog.d/` directories per project with fragment templates
- GitHub workflows for release proposals and tag creation
- Project-prefixed tags: `setuptools-scm-vX.Y.Z`, `vcs-versioning-vX.Y.Z`

## Version Scheme

Fragment types determine version bumps:
- `removal` → major bump
- `feature`, `deprecation` → minor bump
- `bugfix`, `doc`, `misc` → patch bump

Entry point: `vcs_versioning._version_schemes._towncrier:version_from_fragments`

Tests: `vcs-versioning/testing_vcs/test_version_scheme_towncrier.py`

## Workflows

**Release Proposal** (`.github/workflows/release-proposal.yml`):
Manual trigger, runs towncrier, creates labeled PR

**Tag Creation** (`.github/workflows/create-release-tags.yml`):
On PR merge, creates tags and draft releases from PR title, triggers PyPI upload.
A failure opens a `Release from #<PR> did not start` issue; a re-run reuses what
exists and closes it.

**Modified Upload** (`.github/workflows/python-tests.yml`):
Split per-project upload jobs filtered by tag prefix, gated on all test jobs and
on the built files carrying the tag's version. After the PyPI upload, the
packages are attached to the draft release and it is published. A failed release
run opens a `Release <tag> did not publish` issue; publishing closes it.

## Usage

**Contributors:** Add changelog fragment to `{project}/changelog.d/{number}.{type}.md`

**Maintainers:** Trigger release proposal workflow, review PR, merge to create tags and upload to PyPI

## Design Notes

- Version scheme is single source of truth, no custom scripts
- Manual approval via PR review
- Workflows fail explicitly if required data is missing
- Tag prefix filtering controls package uploads

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [TESTING.md](./TESTING.md) for details.

## Tag Format Migration

Both product lines release from the same Git history but under different
prefixes (`setuptools-scm-vX.Y.Z`, `vcs-versioning-vX.Y.Z`).  A project moving
from the old spelling (`vX.Y.Z`) to its prefixed spelling must be judged by
the tag Git actually selects, not by the version it formats to.

`git describe` picks the nearest reachable tag by commit count.  A tag from
the other line can be nearer to `HEAD`, and a re-tag can land on a later
commit than the old baseline.  Either way the formatted base version can stay
identical while the baseline -- and every later `dist`/`devN` count -- has
moved.  Comparing version strings is exactly the check that cannot see this.

Run the gate before switching:

```bash
# new spelling on the old baseline commit -> passes
uv run check-tag-migration \
    --repo . --new-prefix setuptools-scm-v \
    --version-scheme towncrier-fragments
```

It prints, for the old line, the new line, and the unfiltered nearest tag:

- the raw tag `git describe` selected,
- that tag's commit,
- the commit distance since it,
- the version that would be formatted at that distance.

The switch passes only when the new tag resolves to the *same baseline
commit* at the *same distance* as the old tag, each tag being its own line's
spelling.  A nearer tag from another prefix is reported as well, since any
configuration that loses its prefix filter selects it and still formats to
the same version.  `--json` emits the same evidence for a release step, and
the reusable release workflow runs this gate before building a release PR.

**Old maintenance line.** A maintenance commit usually predates the new tags,
so the two spellings cannot both be resolved there.  Pass
`--before-migration` together with the distance the existing artifact was
built at:

```bash
uv run check-tag-migration --repo . --new-prefix setuptools-scm-v \
    --before-migration --shipped-distance 6 --shipped-version 9.2.3
```

The check respells the old tag as `<new-prefix><old-tag-without-prefix>`,
renders it at that distance, and requires the result to equal the stated
shipped version (or, when none is stated, the old tag's version at the same
distance).  Without `--shipped-distance` an advanced maintenance commit is
refused, because HEAD's distance is not the one the artifact was built at.
This keeps the branch reproducible from the same history without making it
adopt tags it cannot contain.

**Go-live checklist (new line).**

- `git describe --tags --long --match '<prefix>*[0-9]*'` names the prefixed tag
  at the recorded distance.
- The prefixed tag is on the old baseline commit, not a later one.
- A build from that commit carries the intended version.
- The baseline tag is kept separate from any nearer foreign tag.

**Rollback / repair.**

- Restore `tag.prefix = "v"` (and the old `tag.regex` /
  `scm.git.describe_command`) in the project's `pyproject.toml`.
- Delete the misplaced tag locally and on the remote
  (`git tag -d <new-prefix><version>`, then push the deletion).
- Re-create it on the old baseline commit and push.
- Re-run the check; switch only after it passes.

**Maintenance go-live checklist.**

- The checked-out commit is the same one that produced the existing artifact.
- `--before-migration --shipped-distance <n>` reports the respelled version
  equals the shipped version.
- The release job builds from that commit, not from `main`.

**Maintenance rollback.**

- Keep `tag.prefix = "v"`; the branch did not change, so no tag is re-pointed.
- If the check refuses, supply the artifact's distance (from the build log's
  `devN`) rather than weakening the check.
