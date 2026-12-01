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

Validation stops at the structure. URL and path fields, including
``packages.index``, are stored as-is. They are not checked to be valid URLs
or paths, and relative paths are not resolved against the location of the
lock file. A wheel or sdist entry with no ``name`` takes its filename from
the last component of its ``path`` or ``url``; nothing else is read from
these fields. ``hashes`` tables must be non-empty and their values must be
strings, but algorithm names and digest formats are not checked. Nothing is
downloaded, so checking hashes and sizes against the actual artifacts is up
to the caller.

Controlled local-source resolution
----------------------------------

A lock file is often produced in one project and handed to a separate,
separately approved workspace for installation. Because validation never
resolves a ``path``, naively joining relative references to the current
working directory -- or to wherever the moved lock file now sits -- could
silently point the consumer at objects outside what it was approved to read.
:func:`resolve_local_sources` provides an explicit, read-only convention that
keeps the approved scope tied to the project the caller names instead of the
lock file's location.

The caller passes two things:

* ``project_root`` -- the root of the project explicitly approved for this
  lock file. Relative references are interpreted against this root, never
  against the lock file's own path or the current working directory. If it is
  omitted, every local reference comes back as
  :attr:`~packaging.pylock.LocalSourceStatus.ROOT_REQUIRED` and nothing is
  read.
* ``registered_paths`` -- the allowlist of objects the approving workspace has
  registered as readable. A relative reference is classified
  :attr:`~packaging.pylock.LocalSourceStatus.ALLOWED` only when it resolves to
  a path inside ``project_root`` **and** that resolved path is in this set.
  References that escape the root (for example via ``..``), paths that were
  not registered, and absolute paths are returned as
  :attr:`~packaging.pylock.LocalSourceStatus.UNREGISTERED` or
  :attr:`~packaging.pylock.LocalSourceStatus.ABSOLUTE` with no usable path, so
  the untrusted object is never opened pending review.

Ordinary URL sources are preserved as
:attr:`~packaging.pylock.LocalSourceStatus.URL` and left untouched. The helper
only computes paths and compares them against the allowlist: it never opens an
artifact and never performs network access, so moving a lock file cannot widen
the set of readable objects.

.. code-block:: python

    from pathlib import Path

    from packaging.pylock import LocalSourceStatus, resolve_local_sources

    resolutions = resolve_local_sources(
        pylock,
        project_root=Path("/approved/project"),
        registered_paths={Path("/approved/project/vendor/widget-1.0.tar.gz")},
    )
    for resolution in resolutions:
        if resolution.readable:
            # resolution.path is the single path inside the approved scope.
            ...
        elif resolution.status is LocalSourceStatus.ROOT_REQUIRED:
            # caller must name the project root before anything is checked
            ...
        else:
            # UNREGISTERED / ABSOLUTE / URL: leave unread or unfetched
            ...

Reference
---------

.. automodule:: packaging.pylock
    :members:
    :exclude-members: __init__, __new__
