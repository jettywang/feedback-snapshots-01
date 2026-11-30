Direct URLs
===========

.. currentmodule:: packaging.direct_url

Parse and validate `direct_url.json files <https://packaging.python.org/en/latest/specifications/direct-url/>`_.

.. versionadded:: 26.1

Usage
-----

.. code-block:: python

    import json
    from pathlib import Path

    from packaging.direct_url import ArchiveInfo, DirectUrl, DirInfo, VcsInfo

    # A VCS direct URL
    vcs_direct_url = DirectUrl(
        url="https://git.example.com/repo.git",
        vcs_info=VcsInfo(
            vcs="git",
            commit_id="2df7bdd8dfef7b879390b9fc4016f02af2f118d4",
            requested_revision="1.1.0",
        ),
    )

    # An archive direct URL
    archive_direct_url = DirectUrl(
        url="https://example.com/archive.tar.gz",
        archive_info=ArchiveInfo(
            hashes={
                "sha256": "dc321a1c18a37b5438424ef3714524229dab5f4f78b297671359426fef51be6c"
            }
        ),
    )

    # A local editable direct URL
    archive_direct_url = DirectUrl(
        url="file:///home/project/example",
        dir_info=DirInfo(
            editable=True,
        ),
    )

    # Serialization to JSON
    Path("/tmp/direct_url.json").write_text(
        json.dumps(vcs_direct_url.to_dict()), encoding="utf-8"
    )

    # Load from JSON. The resulting DirectUrl object is validated against the
    # specification, else a DirectUrlValidationError is raised
    direct_url = DirectUrl.from_dict(
        json.loads(Path("/tmp/direct_url.json").read_text(encoding="utf-8"))
    )

    # You can validate a manually constructed DirectUrl class
    vcs_direct_url.validate()

Sharing records in dependency tickets
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A record may embed deployment credentials in its URL and it may carry
provenance that identifies the originating system. Use
:meth:`DirectUrl.to_ticket_dict` to build a view that is safe to attach to a
ticket shared with an external maintainer:

.. code-block:: python

    from packaging.direct_url import SourceOrigin

    direct_url = DirectUrl(
        url="https://deploy:secret@git.example.com/repo.git",
        vcs_info=VcsInfo(vcs="git", commit_id="2df7bdd8"),
        origin=SourceOrigin(
            producer="deploy-system-2026.12",
            record_path="/var/lib/deploy/direct_url/repo.json",
        ),
    )
    ticket = direct_url.to_ticket_dict()
    # ticket["url"] is "https://git.example.com/repo.git" and neither
    # "deploy" nor "secret" appear anywhere in the view. The original
    # direct_url object is not modified.
    assert "secret" not in str(ticket)
    assert direct_url.url == "https://deploy:secret@git.example.com/repo.git"

The same credential-stripping rules as :meth:`DirectUrl.to_dict` apply, so
PEP 610 environment-variable references (``${USER}``) and safe user names
such as ``git`` are preserved. The ``origin`` mapping exposes the
:class:`SourceOrigin` provenance and an ``identified`` flag. Historical
records that carry no identity fields are still read; their view sets
``identified`` to ``False`` and lists the limitation under ``limitations``
instead of failing.

Records reconstructed from a lock file can use
:meth:`SourceOrigin.from_lock_file` to record where they came from.

Reference
---------

.. autoclass:: DirectUrl
    :members: from_dict, to_dict, to_ticket_dict, validate, origin_type, has_embedded_credentials
    :exclude-members: __init__, __new__

.. autoclass:: OriginType
    :members:
    :undoc-members:
    :exclude-members: __init__, __new__

.. autoclass:: SourceOrigin
    :members:
    :undoc-members:
    :exclude-members: __init__, __new__

.. autoclass:: ArchiveInfo
    :members:
    :undoc-members:
    :exclude-members: __init__, __new__

.. autoclass:: DirInfo
    :members:
    :undoc-members:
    :exclude-members: __init__, __new__

.. autoclass:: VcsInfo
    :members:
    :undoc-members:
    :exclude-members: __init__, __new__

The following exception may be raised by this module:

.. autoexception:: DirectUrlValidationError
    :exclude-members: __init__, __new__
