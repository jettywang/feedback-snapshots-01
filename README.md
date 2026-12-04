# Dep-Logic

![PyPI - Version](https://img.shields.io/pypi/v/dep-logic)
![Python Version from PEP 621 TOML](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fpdm-project%2Fdep-logic%2Fmain%2Fpyproject.toml)
![GitHub License](https://img.shields.io/github/license/pdm-project/dep-logic)


Python dependency specifications supporting logical operations

## Installation

```bash
pip install dep-logic
```

This library requires Python 3.10 or later.

Currently, it contains two sub-modules:

- `dep_logic.specifier` - a module for parsing and calculating PEP 440 version specifiers.
- `dep_logic.markers` - a module for parsing and calculating PEP 508 environment markers.

## What does it do?

This library allows logic operations on version specifiers and environment markers.

For example:

```pycon
>>> from dep_logic.specifiers import parse_version_specifier
>>>
>>> a = parse_version_specifier(">=1.0.0")
>>> b = parse_version_specifier("<2.0.0")
>>> print(a & b)
>=1.0.0,<2.0.0
>>> a = parse_version_specifier(">=1.0.0,<2.0.0")
>>> b = parse_version_specifier(">1.5")
>>> print(a | b)
>=1.0.0
```

For markers:

```pycon
>>> from dep_logic.markers import parse_marker
>>> m1 = parse_marker("python_version < '3.8'")
>>> m2 = parse_marker("python_version >= '3.6'")
>>> print(m1 & m2)
python_version < "3.8" and python_version >= "3.6"
```

## Revocable version approvals

`dep_logic.approvals` builds a revocable approval expression on top of the
specifier engine for patch-governance workflows: each `Approval` keeps its
original PEP 440 range and boundary semantics plus an explicit prerelease
policy, while `ApprovalRegistry` merges active approvals with logical OR for
display and keeps a provenance ledger that maps the merged display range back
to its sources (including shared adjacent boundaries). Revoking one approval
re-evaluates the remaining original ranges instead of subtracting the withdrawn
range from the merged string, so a boundary covered by two approvals survives
via the other record.

```python
from dep_logic.approvals import Approval, ApprovalRegistry, PrereleasePolicy

registry = ApprovalRegistry(
    [
        Approval(id="APR-STD-14", expression=">=1.4,<=1.5"),
        Approval(
            id="APR-EMG-15",
            expression=">=1.5,<1.7",
            prerelease_policy=PrereleasePolicy.INCLUDE_IN_RANGE,
        ),
    ]
)
print(registry.display_expression())  # >=1.4,<1.7  (display view only)
registry.provenance()  # segment -> source approvals; shared boundary 1.5
registry.revoke("APR-EMG-15", reason="early withdrawal")
registry.evaluate("1.5").sources  # ("APR-STD-14",) - closed boundary retained
```

A runnable adjacent-boundary checklist that checks the same independent
version samples before and after the revocation (with a built-in self-check)
lives at `examples/revocable_patch_approvals.py`:

```sh
.venv/bin/python examples/revocable_patch_approvals.py
```

## About the project

This project is based on @sdispater's [poetry-core](https://github.com/python-poetry/poetry-core) code, but it includes additional packages and a lark parser, which increases the package size and makes it less reusable.

Furthermore, `poetry-core` does not always comply with PEP-508. As a result, this project aims to offer a lightweight utility for dependency specification logic using [PyPA's packaging](https://github.com/pypa/packaging).

Submodules:

- `dep_logic.specifiers` - PEP 440 version specifiers
- `dep_logic.markers` - PEP 508 environment markers
- `dep_logic.tags` - PEP 425 platform tags
- `dep_logic.approvals` - revocable version approvals with source provenance and prerelease policy

## Caveats

Logic operations with `===<string>` specifiers is partially supported.
