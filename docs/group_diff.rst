Dependency Group Diffs
======================

.. currentmodule:: packaging.group_diff

When the same ``[dependency-groups]`` table feeds several pipeline jobs, an
approver needs to know whether a candidate change actually alters the
requirements handed to each job's installation step. This module provides a
read-only comparison of two versions of that table. It does not modify either
declaration and is independent of the resolver used by the deployment
pipeline: every query builds fresh
:class:`~packaging.dependency_groups.DependencyGroupResolver` instances.

Each job is described by a :class:`JobSpec`: its root groups and the marker
environment it evaluates requirements against. Markers are evaluated with the
``requirement`` context on top of the current process environment, with the
job's overrides applied. When a job overrides ``python_version``,
``python_full_version`` is derived from it unless the job supplies one
explicitly.

.. versionadded:: 26.4

Outcomes
--------

For every job the result distinguishes:

* ``unchanged`` -- the effective requirement sequence is identical, including
  requirements a marker caused this job to skip;
* ``spelling-only`` -- every parsed requirement is identical while the raw
  strings differ (whitespace, quoting, equivalent specifier spellings);
* ``sequence-changed`` -- the ordered requirements actually differ;
* ``error`` -- the job's groups are missing, cyclic, otherwise invalid, or a
  marker cannot be evaluated in the supplied environment.

Requirements reached through different include paths stay separate entries,
so duplicates retain their order, count, and full source path. An error in one
job never removes the confirmable results of the other jobs. Results are
returned sorted by job name and do not depend on query order.

Usage
-----

.. doctest::

    >>> from packaging.group_diff import JobSpec, diff_dependency_groups
    >>> current = {
    ...     "shared": ["six; python_version < '3.12'", "attrs>=23"],
    ...     "build": ["wheel", {"include-group": "shared"}],
    ... }
    >>> candidate = {
    ...     "shared": ['six ; python_version < "3.12"', "attrs >= 23"],
    ...     "build": ["wheel", {"include-group": "shared"}],
    ... }
    >>> jobs = [JobSpec("build", ("build",), {"python_version": "3.11"})]
    >>> result = diff_dependency_groups(candidate, current, jobs)[0]
    >>> result.status
    'spelling-only'
    >>> result.old.effective[1].raw
    'six ; python_version < "3.12"'
    >>> result.old.effective[1].source
    'build[1] -> shared > shared[0]'

Reference
---------

Entry Points
''''''''''''

.. autofunction:: diff_dependency_groups

.. autofunction:: resolve_job

.. autofunction:: render_report

.. autofunction:: result_to_dict

Object Model
''''''''''''

.. autoclass:: JobSpec
    :members:

.. autoclass:: DependencyGroupDiff
    :members:

.. autoclass:: JobResolution
    :members:

.. autoclass:: ResolvedEntry
    :members:

.. autoclass:: SourceFrame
    :members:

.. autoclass:: JobDiffResult
    :members:

.. autoclass:: EntryDelta
    :members:

.. autoclass:: JobError
    :members:
