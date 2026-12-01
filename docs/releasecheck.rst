Offline Release Checks
======================

.. currentmodule:: packaging.releasecheck

Review a candidate release against an already-approved distribution using only
:mod:`packaging`'s own parsers and validators.  No network access is performed,
so the check runs fully offline from local core metadata and a PEP 751
pylock file.

The comparison reports only the fields whose values changed.  A change to a
release-condition field (compatibility or legal terms) marks the approval as
needing re-review; descriptive fields are recorded but never block the
approval.  Missing or unparseable data produces a :class:`TraceStatus` rather
than a guess, while the prior approval identifier is always preserved on the
report.

Usage
-----

.. code-block:: python

    from packaging.releasecheck import check_release_files

    report = check_release_files(
        "auditdemo-1.0.0.metadata",
        "auditdemo-2.0.0-compatibility.metadata",
        prior_approval="APR-2026-0001",
        lock_path="auditdemo.pylock.toml",
    )

    report.requires_rereview        # True when a release condition changed
    report.rereview_fields          # e.g. ("requires_dist", "requires_python")
    report.affected_targets         # lock entries of the changed package
    report.trace_items              # entries a human must trace manually

Reading
-------

.. autofunction:: read_metadata
.. autofunction:: load_metadata
.. autofunction:: read_lock
.. autofunction:: load_lock

Checking
--------

.. autofunction:: check_release
.. autofunction:: check_release_files

Results
-------

.. autoclass:: ReleaseCheckReport
    :members:

.. autoclass:: FieldChange
    :members:

.. autoclass:: TargetImpact
    :members:

.. autoclass:: FieldCategory
    :members:

.. autoclass:: TraceStatus
    :members:
