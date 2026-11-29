# Waiver provenance experiment

Two approvals exist for the same advisory ID, `CVE-2020-1234`:

| source | purpose | scope | approved |
| --- | --- | --- | --- |
| `SEC-1234` | project maintainer approval for the release | `release` | yes |
| `local debugging` | reproduce the finding on a workstation | `local` | no |

Run the CLI from this directory:

```sh
# 1. Normal scan: both approvals are kept; the local one is the selected basis.
ruby -I../../lib ../../bin/bundle-audit check bundle --database advisory-db

# 2. Normal scan plus an ad-hoc command-line ignore: project and command
#    waivers all survive with their own source and purpose.
ruby -I../../lib ../../bin/bundle-audit check bundle --database advisory-db \
  --ignore CVE-2020-1234

# 3. Release gate: only the approved, release-scoped approval applies.
ruby -I../../lib ../../bin/bundle-audit check bundle --database advisory-db --gate
```

## Recorded runs

```text
$ ruby -I../../lib ../../bin/bundle-audit check bundle --database advisory-db
Ignored: CVE-2020-1234 for test (0.1.0)
  Source: local debugging (selected)
  Purpose: reproduce the finding on a workstation
  Scope: local (not approved)
  Source: SEC-1234
  Purpose: project maintainer approval for the release
  Scope: release (approved)
No vulnerabilities found
# exit 0

$ ruby -I../../lib ../../bin/bundle-audit check bundle --database advisory-db --ignore CVE-2020-1234
Ignored: CVE-2020-1234 for test (0.1.0)
  Source: command line (selected)
  Purpose: ad-hoc scan
  Scope: local (not approved)
  Source: local debugging
  Purpose: reproduce the finding on a workstation
  Scope: local (not approved)
  Source: SEC-1234
  Purpose: project maintainer approval for the release
  Scope: release (approved)
No vulnerabilities found
# exit 0

$ ruby -I../../lib ../../bin/bundle-audit check bundle --database advisory-db --gate
Ignored: CVE-2020-1234 for test (0.1.0)
  Source: SEC-1234 (selected)
  Purpose: project maintainer approval for the release
  Scope: release (approved)
No vulnerabilities found (release gate)
# exit 0
```

The `--ignore` option still works as an ordinary scan option. It adds a
`command line` waiver that is local-only, so it never becomes the release
gate's basis.

## Gate with only a local waiver

The `local-only/` directory keeps the same lockfile but only the
`local debugging` entry. A normal scan still suppresses the advisory, while
the gate reports it and exits `1`:

```text
$ ruby -I../../lib ../../bin/bundle-audit check local-only --database advisory-db --gate
Name: test
Version: 0.1.0
CVE: CVE-2020-1234
Criticality: Critical
URL: https://example.com/CVE-2020-1234
Title: Test advisory for waiver provenance
Solution: update to '>= 1.0.0'

Vulnerabilities found!
# exit 1
```
