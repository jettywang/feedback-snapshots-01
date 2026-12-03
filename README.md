[![pypi version](https://img.shields.io/pypi/v/check-jsonschema.svg)][pypi]
[![supported pythons](https://img.shields.io/pypi/pyversions/check-jsonschema.svg)][pypi]
[![build](https://github.com/python-jsonschema/check-jsonschema/actions/workflows/build.yaml/badge.svg)](https://github.com/python-jsonschema/check-jsonschema/actions/workflows/build.yaml)
[![pre-commit.ci status](https://results.pre-commit.ci/badge/github/python-jsonschema/check-jsonschema/main.svg)](https://results.pre-commit.ci/latest/github/python-jsonschema/check-jsonschema/main)
[![readthedocs documentation](https://readthedocs.org/projects/check-jsonschema/badge/?version=stable&style=flat)][docs]

[![check-jsonschema logo](https://github.com/python-jsonschema/check-jsonschema/raw/main/docs/_static/logo.png)][docs]

# check-jsonschema

A JSON Schema CLI and [pre-commit](https://pre-commit.com/) hook built on [jsonschema](https://github.com/python-jsonschema/jsonschema/).
The schema may be specified as a local or remote (HTTP or HTTPS) file.

Remote files are automatically downloaded and cached if possible.

## Usage

`check-jsonschema` can be installed and run as a CLI tool, or via pre-commit.

### Example pre-commit config

The following configuration uses `check-jsonschema` to validate Github Workflow
files.

```yaml
- repo: https://github.com/python-jsonschema/check-jsonschema
  rev: 0.40.0
  hooks:
    - id: check-github-workflows
      args: ["--verbose"]
```

### Installing and Running as a CLI Tool

Install with `pipx` or `brew`:

    pipx install check-jsonschema

or

    brew install check-jsonschema

Then run, as in

    check-jsonschema --schemafile schema.json instance.json

## Release Drills

The repository includes a self-contained, runnable release-process drill for
validation "modes" (JSON Schema rule packs) under
[`drills/mode-release/`](drills/mode-release/README.md). It exercises the real
CLI (`--check-metaschema`, `--schemafile`, `-o json`, exit codes) to walk a
mode through meta-mode gate → pending review → approval → activation →
instance verification, keeps an active baseline, a meta-passing candidate, and
a project-declared local mode together, and proves fallback business output
when a switch fails. Run it with:

    ./drills/mode-release/run-drill.sh

The on-call runbook (Chinese) documents how to distinguish a failed config
check, a mode pending review, and an enabled mode from actual command-line
output and archived receipts.

## Project Information

- [Documentation][docs]
- [Changelog][changelog]
- [Contributing][contrib]
- [Source][repo]
- [PyPI][pypi]

[docs]: https://check-jsonschema.readthedocs.io/
[changelog]: https://check-jsonschema.readthedocs.io/en/stable/changelog.html
[contrib]: https://github.com/python-jsonschema/check-jsonschema/blob/main/.github/CONTRIBUTING.md
[repo]: https://github.com/python-jsonschema/check-jsonschema/
[pypi]: https://pypi.org/project/check-jsonschema/
