=================
packageurl-python
=================

Python library to parse and build "purl" aka. Package URLs.
See https://github.com/package-url/purl-spec for details.

Join the discussion at https://gitter.im/package-url/Lobby or enter a ticket for support.

License: MIT

Tests and build status
======================

+----------------------+
| **Tests and build**  |
+======================+
| |ci-tests|           |
+----------------------+

Install
=======
::

    pip install packageurl-python

Usage
=====
::

    >>> from packageurl import PackageURL

    >>> purl = PackageURL.from_string("pkg:maven/org.apache.commons/io@1.3.4")
    >>> print(purl.to_dict())
    {'type': 'maven', 'namespace': 'org.apache.commons', 'name': 'io', 'version': '1.3.4', 'qualifiers': None, 'subpath': None}

    >>> print(purl.to_string())
    pkg:maven/org.apache.commons/io@1.3.4

    >>> print(str(purl))
    pkg:maven/org.apache.commons/io@1.3.4

    >>> print(repr(purl))
    PackageURL(type='maven', namespace='org.apache.commons', name='io', version='1.3.4', qualifiers={}, subpath=None)

Utilities
=========

Django models
^^^^^^^^^^^^^

`packageurl.contrib.django.models.PackageURLMixin` is a Django abstract model mixin to
use Package URLs in Django.

SQLAlchemy mixin
^^^^^^^^^^^^^^^^

`packageurl.contrib.sqlalchemy.mixin.PackageURLMixin` is a SQLAlchemy declarative mixin
to use Package URLs in SQLAlchemy models.

URL to PURL
^^^^^^^^^^^

`packageurl.contrib.url2purl.get_purl(url)` returns a Package URL inferred from an URL.

::

    >>> from packageurl.contrib import url2purl
    >>> url2purl.get_purl("https://github.com/package-url/packageurl-python")
    PackageURL(type='github', namespace='package-url', name='packageurl-python', version=None, qualifiers={}, subpath=None)

PURL to URL
^^^^^^^^^^^

- `packageurl.contrib.purl2url.get_repo_url(purl)` returns a repository URL inferred
  from a Package URL.
- `packageurl.contrib.purl2url.get_download_url(purl)` returns a download URL inferred
  from a Package URL.
- `packageurl.contrib.purl2url.get_inferred_urls(purl)` return all inferred URLs
  (repository, download) from a Package URL.

::

    >>> from packageurl.contrib import purl2url

    >>> purl2url.get_repo_url("pkg:gem/bundler@2.3.23")
    "https://rubygems.org/gems/bundler/versions/2.3.23"

    >>> purl2url.get_download_url("pkg:gem/bundler@2.3.23")
    "https://rubygems.org/downloads/bundler-2.3.23.gem"

    >>> purl2url.get_inferred_urls("pkg:gem/bundler@2.3.23")
    ["https://rubygems.org/gems/bundler/versions/2.3.23", "https://rubygems.org/downloads/bundler-2.3.23.gem"]

Source records and offline provenance
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

`packageurl.contrib.source_records` associates the Package URL inferred by
`url2purl` with the original observations of a preservation manifest:
download requests with the files kept on hand and their accompanying digests,
and staff-recorded package description pages or navigation entries. It runs
fully offline, reuses the existing converter unchanged and keeps every original
observation (URL, kind, recorded digest and raw record) alongside the inferred
coordinate.

A download record supports artifact identification only when its accompanying
digest matches the file referenced by that record. Description pages,
missing-file downloads and digest conflicts are retained as observations with
explicit evidence states (``attested``, ``digest_conflict``,
``missing_artifact``, ``digest_missing`` or ``page_observation``).

::

    >>> from packageurl.contrib.source_records import SourceRecordRegistry
    >>> registry = SourceRecordRegistry.from_manifest(
    ...     "tests/data/provenance/manifest.json"
    ... )
    >>> report = registry.organize()
    >>> coordinate = report.coordinate("pkg:pypi/mirror-demo@1.2.3")
    >>> sorted(coordinate.record_ids)
    ['dl-conflict-005', 'dl-missing-004', 'dl-sdist-001', 'dl-wheel-002', 'page-pypi-003']
    >>> [(e.record_id, e.status.value) for e in coordinate.evidence]
    [('dl-sdist-001', 'attested'), ('dl-wheel-002', 'attested'),
     ('page-pypi-003', 'page_observation'), ('dl-missing-004', 'missing_artifact'),
     ('dl-conflict-005', 'digest_conflict')]

Input order does not affect the grouped view, and re-running ``organize()``
after withdrawing or changing an artifact refreshes only the evidence paired
with that artifact and digest. The ready-made scenario lives in
``tests/data/provenance/`` (regenerate with
``etc/scripts/prepare_provenance_fixtures.py``), is exercised by
``tests/contrib/test_source_records.py`` and can be walked through with
``etc/scripts/provenance_demo.py``.

Run tests
=========

Install test dependencies::

    python3 thirdparty/virtualenv.pyz --never-download --no-periodic-update .
    bin/pip install -e ."[test]"

Run tests::

    bin/pytest tests

Make a new release
==================

- Start a new release branch
- Update the CHANGELOG.rst, AUTHORS.rst, and README.rst if needed
- Bump version in setup.cfg
- Run all tests
- Install restview and validate that all .rst docs are correct
- Commit and push this branch
- Make a PR and merge once approved
- Tag and push that tag. This triggers the pypi-release.yml workflow that takes care of
  building the dist release files and upload those to pypi::

    VERSION=v0.x.x
    git tag -a $VERSION -m "Tag $VERSION"
    git push origin $VERSION

- Review the GitHub release created by the workflow at
  https://github.com/package-url/packageurl-python/releases

.. |ci-tests| image:: https://github.com/package-url/packageurl-python/actions/workflows/ci.yml/badge.svg?branch=main
    :target: https://github.com/package-url/packageurl-python/actions/workflows/ci.yml
    :alt: CI Tests and build status
