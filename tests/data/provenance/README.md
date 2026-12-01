# Provenance fixtures (job 58244)

Offline preservation-manifest fixtures for
`packageurl.contrib.source_records`. Everything is local and deterministic;
no network access is required.

## Scenario

All five recorded URLs are converted by the unmodified
`packageurl.contrib.url2purl` converter to the same coordinate:

```
pkg:pypi/mirror-demo@1.2.3
```

| Record | Kind | Local artifact | Accompanying digest | Evidence state |
| --- | --- | --- | --- | --- |
| `dl-sdist-001` | `download` | `artifacts/mirror-demo-1.2.3.tar.gz` (sdist) | matches file | `attested` |
| `dl-wheel-002` | `download` | `artifacts/mirror_demo-1.2.3-py3-none-any.whl` (wheel) | matches file | `attested` |
| `page-pypi-003` | `description_page` | none (duty-officer notes) | none | `page_observation` |
| `dl-missing-004` | `download` | `artifacts/mirror-demo-1.2.3-missing.tar.gz` (absent) | present | `missing_artifact` |
| `dl-conflict-005` | `download` | `artifacts/mirror-demo-1.2.3-conflict.tar.gz` | does not match file | `digest_conflict` |

The two artifacts are the same release version in two distribution formats
(sdist + wheel). The conflict record's summary is the genuine sdist digest,
while its preserved file contains different bytes.

## Regenerate

```sh
.venv/bin/python etc/scripts/prepare_provenance_fixtures.py
```

The generator rebuilds the archives with fixed timestamps and rewrites
`manifest.json` with the computed SHA-256 digests.

## Verify the acceptance behavior

```sh
.venv/bin/python -m pytest -q -o addopts= tests/contrib/test_source_records.py
.venv/bin/python etc/scripts/provenance_demo.py
```

The tests cover input-order independence, same-coordinate recovery of every
observation, digest-gated attestation, and the withdrawal/tampering checks in
temporary copies where only the evidence paired with the affected artifact
changes.
