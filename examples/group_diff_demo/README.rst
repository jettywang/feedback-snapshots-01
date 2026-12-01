Read-only dependency-group diff demo
====================================

A small project showing how two versions of the same ``[dependency-groups]``
table can be compared for the two pipeline jobs that share it:

* ``build-py311`` installs the ``build`` root against a Python 3.11 marker
  environment;
* ``release-py313`` installs against a Python 3.13 marker environment, where
  the ``six`` constraint in the ``shared`` group is not adopted.

The baseline ``release`` group includes ``shared`` twice (once directly and
once through ``build``), so the release sequence contains duplicate
requirements whose two include paths are reported separately.

Files
-----

* ``pyproject.base.toml`` -- the deployed table.
* ``jobs.toml`` -- each job's root groups and marker environment.
* ``candidates/pyproject.wording.toml`` -- whitespace/quote rewrites only.
* ``candidates/pyproject.reorder.toml`` -- swaps the two ``release`` includes.
* ``candidates/pyproject.cycle.toml`` -- adds a ``canary`` branch that closes
  an include cycle through ``build``.
* ``root-overrides.cycle.toml`` -- keeps the release job on a root set the
  cyclic branch cannot reach.

Run
---

From the repository root::

    PYTHONPATH=src python examples/group_diff_demo/run_demo.py

The script asserts, for every candidate:

* the per-job status (``unchanged``, ``spelling-only``, ``sequence-changed``
  or ``error``);
* that querying the same jobs in the opposite order returns identical
  results;
* that the cycle candidate only fails the job whose roots traverse the
  cyclic branch.

The same comparison is available as a CLI::

    PYTHONPATH=src python examples/group_diff_demo/group_diff_cli.py \
        examples/group_diff_demo/candidates/pyproject.reorder.toml \
        examples/group_diff_demo/pyproject.base.toml \
        examples/group_diff_demo/jobs.toml

Exit codes: ``0`` no effective change, ``1`` a sequence changed, ``2`` a
job-level error.
