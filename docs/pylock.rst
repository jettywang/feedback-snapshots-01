Lock Files
==========

.. currentmodule:: packaging.pylock

Parse and validate `pylock.toml files <https://packaging.python.org/en/latest/specifications/pylock-toml/>`_.

.. versionadded:: 26.0

Usage
-----

.. code-block:: python

    import tomllib
    from pathlib import Path

    from packaging.pylock import Package, PackageWheel, Pylock, is_valid_pylock_path
    from packaging.utils import NormalizedName
    from packaging.version import Version

    # validate a pylock file name
    assert is_valid_pylock_path(Path("pylock.example.toml"))

    # parse and validate pylock file
    toml_dict = tomllib.loads(Path("pylock.toml").read_text(encoding="utf-8"))
    pylock = Pylock.from_dict(toml_dict)
    # the resulting pylock object is validated against the specification,
    # else a PylockValidationError is raised

    # generate a pylock file
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=NormalizedName("example-package"),
                version=Version("1.0.0"),
                wheels=[
                    PackageWheel(
                        url="https://example.com/example_package-1.0.0-py3-none-any.whl",
                        hashes={"sha256": "0fd.."},
                    )
                ],
            )
        ],
    )
    toml_dict = pylock.to_dict()
    # use a third-party library to serialize to TOML

    # you can validate a manually constructed Pylock class
    pylock.validate()

    # select packages to install for the current environment
    for package, artifact in pylock.select():
        print(f"Install {package.name} from {artifact}")

    # audit what each target actually selects against approved artifacts
    from packaging.markers import default_environment
    from packaging.pylock import SelectionTarget
    from packaging.tags import sys_tags

    target = SelectionTarget(
        name="release-linux",
        environment=default_environment(),
        tags=list(sys_tags()),
    )
    (audit,) = pylock.audit_targets([target])
    for result in audit.results:
        print(result.package.name, result.status.name, result.artifact)

Validation
----------

:meth:`Pylock.from_dict` and :meth:`Pylock.validate` check the structure of
the lock file against the specification. Required fields must be present,
fields must have the expected types, package and extra names must be
normalized, and versions, specifiers and markers must parse. Each package
must have exactly one source: distribution files (``sdist`` or ``wheels``),
or one of ``vcs``, ``directory`` or ``archive``. Wheel and sdist filenames
must be parseable (see :func:`~packaging.utils.parse_wheel_filename` and
:func:`~packaging.utils.parse_sdist_filename`) and match the package name
and version.

Selecting for a target
----------------------

:meth:`Pylock.select` chooses one artifact per package. Wheels are ranked by
``tags`` in the order given (``packaging.tags.sys_tags()`` by default), so the
most preferred compatible wheel wins; an incompatible wheel set falls back to
``sdist`` when one is present. :class:`~packaging.pylock.SelectionTarget`
binds one name to the interpreter facts used for that choice.

:meth:`Pylock.audit_targets` runs the same selection once per target, then
checks the selected artifact against ``approved-artifacts``. An approval is
:class:`~packaging.pylock.ApprovedArtifact`, matched by exact file name plus
every declared hash; a package version alone is never evidence. The audit
reports one :class:`~packaging.pylock.SelectionResult` per package with one of
these statuses:

* ``APPROVED``: the selected artifact is covered by an approval.
* ``PATCH_EVIDENCE_MISSING``: a compatible artifact was selected, but no
  approval covers it. The audit does not silently swap to a lower-priority
  approved wheel; ``candidates`` shows what matched in tag order.
* ``NO_COMPATIBLE_ARTIFACT``: no wheel matched the target tags and no sdist
  was available.
* ``NOT_APPLICABLE``: the package has a direct source (VCS, directory, or
  archive) and no distribution hashes to approve.

Approvals can be declared in the lock file:

.. code-block:: toml

    [[approved-artifacts]]
    filename = "demo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"
    hashes = {sha256 = "..."}
    evidence = "SEC-42"

or passed as :class:`~packaging.pylock.ApprovedArtifact` objects in
``Pylock(approved_artifacts=[...])`` or to
``audit_targets(..., approved_artifacts=[...])``. Approval is deliberately
checked after selection: a target that selects an unapproved build fails the
audit instead of changing the tag-priority result. If a target itself cannot
be selected (for example, its Python does not satisfy the lock), its
:class:`~packaging.pylock.TargetSelection` carries the ``PylockSelectError``
in ``error`` while other targets still produce results.
:attr:`SelectionResult.explanation <packaging.pylock.SelectionResult.explanation>`
gives a one-line conclusion suitable for a release report.

Validation stops at the structure. URL and path fields, including
``packages.index``, are stored as-is. They are not checked to be valid URLs
or paths, and relative paths are not resolved against the location of the
lock file. A wheel or sdist entry with no ``name`` takes its filename from
the last component of its ``path`` or ``url``; nothing else is read from
these fields. ``hashes`` tables must be non-empty and their values must be
strings, but algorithm names and digest formats are not checked. Nothing is
downloaded, so checking hashes and sizes against the actual artifacts is up
to the caller.

Reference
---------

.. automodule:: packaging.pylock
    :members:
    :exclude-members: __init__, __new__
