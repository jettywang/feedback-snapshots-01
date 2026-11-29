# bundler-audit

[![CI](https://github.com/rubysec/bundler-audit/actions/workflows/ruby.yml/badge.svg)](https://github.com/rubysec/bundler-audit/actions/workflows/ruby.yml)
[![Gem Version](https://badge.fury.io/rb/bundler-audit.svg)](https://badge.fury.io/rb/bundler-audit)

* [Homepage](https://github.com/rubysec/bundler-audit#readme)
* [Issues](https://github.com/rubysec/bundler-audit/issues)
* [Documentation](http://rubydoc.info/gems/bundler-audit/frames)

## Description

Patch-level verification for [bundler].

## Features

* Checks for vulnerable versions of gems in `Gemfile.lock`.
* Checks for insecure gem sources (`http://` and `git://`).
* Allows ignoring certain advisories that have been manually worked around.
* Prints advisory information.
* Does not require a network connection.

## Synopsis

Audit a project's `Gemfile.lock`:

```
$ bundle-audit
Name: actionpack
Version: 3.2.10
Advisory: OSVDB-91452
Criticality: Medium
URL: http://www.osvdb.org/show/osvdb/91452
Title: XSS vulnerability in sanitize_css in Action Pack
Solution: update to ~> 2.3.18, ~> 3.1.12, >= 3.2.13

Name: actionpack
Version: 3.2.10
Advisory: OSVDB-91454
Criticality: Medium
URL: http://osvdb.org/show/osvdb/91454
Title: XSS Vulnerability in the `sanitize` helper of Ruby on Rails
Solution: update to ~> 2.3.18, ~> 3.1.12, >= 3.2.13

Name: actionpack
Version: 3.2.10
Advisory: OSVDB-89026
Criticality: High
URL: http://osvdb.org/show/osvdb/89026
Title: Ruby on Rails params_parser.rb Action Pack Type Casting Parameter Parsing Remote Code Execution
Solution: update to ~> 2.3.15, ~> 3.0.19, ~> 3.1.10, >= 3.2.11

Name: activerecord
Version: 3.2.10
Advisory: OSVDB-91453
Criticality: High
URL: http://osvdb.org/show/osvdb/91453
Title: Symbol DoS vulnerability in Active Record
Solution: update to ~> 2.3.18, ~> 3.1.12, >= 3.2.13

Name: activerecord
Version: 3.2.10
Advisory: OSVDB-90072
Criticality: Medium
URL: http://direct.osvdb.org/show/osvdb/90072
Title: Ruby on Rails Active Record attr_protected Method Bypass
Solution: update to ~> 2.3.17, ~> 3.1.11, >= 3.2.12

Name: activerecord
Version: 3.2.10
Advisory: OSVDB-89025
Criticality: High
URL: http://osvdb.org/show/osvdb/89025
Title: Ruby on Rails Active Record JSON Parameter Parsing Query Bypass
Solution: update to ~> 2.3.16, ~> 3.0.19, ~> 3.1.10, >= 3.2.11

Name: activesupport
Version: 3.2.10
Advisory: OSVDB-91451
Criticality: High
URL: http://www.osvdb.org/show/osvdb/91451
Title: XML Parsing Vulnerability affecting JRuby users
Solution: update to ~> 3.1.12, >= 3.2.13

Unpatched versions found!
```

Update the [ruby-advisory-db] that `bundle audit` uses:

```
$ bundle-audit update
Updating ruby-advisory-db ...
remote: Counting objects: 44, done.
remote: Compressing objects: 100% (24/24), done.
remote: Total 39 (delta 19), reused 29 (delta 10)
Unpacking objects: 100% (39/39), done.
From https://github.com/rubysec/ruby-advisory-db
 * branch            master     -> FETCH_HEAD
Updating 5f8225e..328ca86
Fast-forward
 CONTRIBUTORS.md                    |  1 +
 gems/actionmailer/OSVDB-98629.yml  | 17 +++++++++++++++++
 gems/cocaine/OSVDB-98835.yml       | 15 +++++++++++++++
 gems/fog-dragonfly/OSVDB-96798.yml | 13 +++++++++++++
 gems/sounder/OSVDB-96278.yml       | 13 +++++++++++++
 gems/wicked/OSVDB-98270.yml        | 14 ++++++++++++++
 6 files changed, 73 insertions(+)
 create mode 100644 gems/actionmailer/OSVDB-98629.yml
 create mode 100644 gems/cocaine/OSVDB-98835.yml
 create mode 100644 gems/fog-dragonfly/OSVDB-96798.yml
 create mode 100644 gems/sounder/OSVDB-96278.yml
 create mode 100644 gems/wicked/OSVDB-98270.yml
ruby-advisory-db: 64 advisories
```

Update the [ruby-advisory-db] and check `Gemfile.lock` (useful for CI runs):

```shell
$ bundle-audit check --update
```

Checking the `Gemfile.lock` without updating the [ruby-advisory-db]:

```shell
$ bundle-audit check --no-update
```

Ignore specific advisories:

```shell
$ bundle-audit check --ignore OSVDB-108664
```

Checking a custom `Gemfile.lock` file:

```shell
$ bundle-audit check --gemfile-lock Gemfile.custom.lock
```

Output the audit's results in JSON:

```shell
$ bundle-audit check --format json
```

Output the audit's results in JSON, to a file:

```shell
$ bundle-audit check --format json --output bundle-audit.json
```

## Rake Tasks

Bundler-audit provides `rake` tasks for checking the code and for updating
its vulnerability database.

Simply add the following code to the `Rakefile`:

```ruby
require 'bundler/audit/task'
Bundler::Audit::Task.new
```

The following `rake` tasks will then become available:

```
$ rake -T
rake bundle:audit
rake bundle:audit:update
```

## Configuration File

bundler-audit also supports a per-project configuration file:

`.bundler-audit.yml`:

```yaml
---
ignore:
  - CVE-YYYY-XXXX
  - ...
```

* `ignore:` \[Array\<String\>\] - A list of advisory IDs to ignore.
* `assessments:` \[Array\<Hash\>\] - Manual severity assessments (see below).

You can provide a path to a config file using the `--config` flag:

```shell
$ bundle-audit check --config bundler-audit.custom.yaml
```

### Manual Severity Assessments

A remediation team can override the CVSS-derived severity for a specific
advisory while its assessment is still in effect. Assessments are bound to an
advisory identifier (CVE, GHSA, or OSVDB) and only apply within their validity
window:

```yaml
---
assessments:
  - advisory: CVE-2020-1234
    severity: low            # none, low, medium, high, or critical
    assessed_at: 2026-01-01  # optional start of the validity window
    expires_at: 2026-12-31   # optional end of the validity window
    source: 整改组            # optional provenance
```

* An assessment is honored from `assessed_at` (if given) through `expires_at`
  (if given), inclusive. An assessment without `expires_at` never expires.
* When an assessment is still effective, its `severity` is used by the gate and
  the output, and the report records that the manual assessment was selected.
* When it has expired (or has not started), the scanner falls back to the
  automatic CVSS score and records which CVSS version and score was used, as
  well as the fact that a manual assessment was present but out of effect.
* When neither a manual assessment nor a CVSS score exists, the report says so
  explicitly and the finding is treated as `medium` for the gate.

Assessments may also be supplied in a separate file with `--assessment-file`;
entries from that file are merged with those in `.bundler-audit.yml`.

The advisory's own automatic severity (`Advisory#criticality`) is never
modified: each {Bundler::Audit::Results::UnpatchedGem} carries the resolved
severity alongside the unchanged `gem` and `advisory`, so findings remain
traceable to the lockfile.

### Severity Gate

By default any finding fails the gate. To fail only on findings at or above a
given effective severity:

```shell
$ bundle-audit check --severity high
```

Insecure sources (`http://` / `git://`) always fail the gate. To evaluate
assessments against a specific point in time (for example, to reproduce a past
run), use `--assessment-at`:

```shell
$ bundle-audit check --severity high --assessment-at 2026-06-01
```

The `json` and `junit` formats include the effective severity, its source,
the CVSS version/score used, and (for `json`) the `severity_threshold` and
`gate_passed` fields.

## Requirements

* [git]
* [ruby] >= 2.0.0
* [rubygems] >= 1.8
* [thor] ~> 1.0
* [bundler] >= 1.2.0

## Install

```shell
$ [sudo] gem install bundler-audit
```

### Git

* Debian / Ubuntu:

```shell
$ sudo apt install git
```

* RedHat / Fedora:

```shell
$ sudo dnf install git
```

* Alpine Linux:

```shell
$ apk add git
```

* macOS:

```shell
$ brew install git
```

## Contributing

1. https://github.com/rubysec/bundler-audit/fork
2. `git clone YOUR_FORK_URI`
3. `cd bundler-audit/`
4. `bundle install`
5. `bundle exec rake spec`
6. `git checkout -b YOUR_FEATURE`
7. Make your changes
8. `bundle exec rake spec`
9. `git commit -a`
10. `git push origin YOUR_FEATURE`

## Policy on Generative AI Contributions

To safeguard project security and respect our maintainers' volunteer time, a human-in-the-loop is strictly required for all submissions. While AI tools are permitted as assistants, contributors must personally review, understand, and take full responsibility for their work. Any contributions that appear to be unreviewed machine output will be closed immediately, and repeat offenders will be banned from the project and reported.


## License

Copyright (c) 2013-2026 Hal Brodigan (postmodern.mod3 at gmail.com)

bundler-audit is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

bundler-audit is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with bundler-audit.  If not, see <https://www.gnu.org/licenses/>.

[git]: https://git-scm.com
[ruby]: https://ruby-lang.org
[rubygems]: https://rubygems.org
[thor]: http://whatisthor.com/
[bundler]: https://bundler.io

[OSVDB]: http://osvdb.org/
[ruby-advisory-db]: https://github.com/rubysec/ruby-advisory-db
