tinycss2 is a low-level CSS parser and generator written in Python: it can
parse strings, return objects representing tokens and blocks, and generate CSS
strings corresponding to these objects.

Based on the CSS Syntax Level 3 specification, tinycss2 knows the grammar of
CSS but doesn't know specific rules, properties or values supported in various
CSS modules.

* Free software: BSD license
* For Python 3.11+, tested on CPython and PyPy
* Documentation: https://doc.courtbouillon.org/tinycss2
* Changelog: https://github.com/Kozea/tinycss2/releases
* Code, issues, tests: https://github.com/Kozea/tinycss2
* Code of conduct: https://www.courtbouillon.org/code-of-conduct
* Professional support: https://www.courtbouillon.org
* Donation: https://opencollective.com/courtbouillon

tinycss2 has been created and developed by Kozea (https://kozea.fr).
Professional support, maintenance and community management is provided by
CourtBouillon (https://www.courtbouillon.org).

Copyrights are retained by their contributors, no copyright assignment is
required to contribute to tinycss2. Unless explicitly stated otherwise, any
contribution intentionally submitted for inclusion is licensed under the BSD
3-clause license, without any additional terms or conditions. For full
authorship information, see the version control history.

Task companion: stylesheet import release review
-------------------------------------------------

The ``release_review/`` package is a self-contained scenario built on top of
tinycss2: it parses ``@import`` rules with their original source positions,
binds each import to a team-registered local material record through a
manifest, verifies the actual content hash and approval state, and emits
signed review receipts. See ``REVIEW_DELIVERY.md`` (acceptance traceability)
and ``release_review/README.md`` (usage and data model). Run
``./scripts/run_publish_review.sh`` to reproduce the parsed reports and
receipts under ``out/``; ``.venv/bin/python -m pytest
tests/test_release_review.py`` runs the invariant tests.
