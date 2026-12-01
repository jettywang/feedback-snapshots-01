Group admission offline acceptance demo
=======================================

This directory is the executable acceptance scenario for Pipenv's
CI-facing *per-group update admission* gate
(``pipenv/routines/group_admission.py`` and the ``pipenv update``
``--admission-*`` / ``--admit-group`` flags).

It prepares **two target environments** (``deploy-py311`` and
``deploy-py312``) and **three groups** (lock sections ``default`` =
deployment/runtime, ``develop`` = development, and ``test`` = a custom
third group) as fully offline dependency graphs under ``graphs/``:

* ``graph_dev_only.json`` — the same top-level update of the dev package
  ``devtool`` (1.0.0 -> 2.0.0) stays inside the ``develop`` group because
  the deployment top-level ``deployapp`` constrains the shared indirect
  dependency ``sharedlib`` to ``<2``.  A single approval of ``develop``
  commits the candidate.
* ``graph_shared.json`` — the same dev update pulls ``sharedlib`` 2.0.0,
  which the deployment group's ``deployapp`` also accepts (``sharedlib>=1``).
  The full candidate therefore changes ``default`` too.  ``sharedlib`` 2.0.0
  requires Python >= 3.12, so the deploy-group change is effective only on
  ``deploy-py312``.  The first run approves only ``develop`` and is blocked;
  the second run adds ``default`` to an approval document bound to the same
  candidate digest and commits.

What the demo captures
---------------------

The harness (``scenario.py``) creates a real temporary project with a real
``Pipfile`` and a baseline ``Pipfile.lock`` written through the real
``pipenv.utils.lockfile.Lockfile`` atomic writer.  Resolution is served by
the deterministic ``OfflineDependencyGraph`` (no network, no resolver
subprocess); the install boundary is a recording ``sync_runner`` in place
of ``pipenv.routines.sync.do_sync``.  A write spy records every
``project.lockfile.write`` call and its content.

The demo asserts, for both profiles:

* the three-way group classification (``requested`` / ``impacted`` /
  ``cosmetic-only`` / ``unchanged``);
* target-interpreter attribution of marker-gated indirect changes;
* per-group source chains (``default[deployapp] > sharedlib`` and
  ``develop[devtool] > sharedlib``);
* zero lock writes and zero install calls while the gate is blocked;
* exactly one real lock write and one sync call after all affected groups
  are approved;
* identical candidate digests across the blocked and approved runs when the
  second group approval is added to the same candidate.

Run it
------

.. code-block:: console

    $ .venv/bin/python examples/group_admission_demo/run_demo.py

The script prints the admission report for every run, the captured side
effects and a summary JSON; it exits ``0`` when every expectation holds and
``1`` otherwise.  The same cycle is exercised by
``tests/unit/test_group_admission_scenario.py``, including a
``do_update``-level run with the graph plugged into the real
``venv_resolve_deps`` boundary.

Programmatic entry points
-------------------------

.. code-block:: python

    from pipenv.routines.group_admission import (
        build_admission_report,
        evaluate_decision,
        build_approval_set,
        render_admission_report,
        OfflineDependencyGraph,
    )

    report = build_admission_report(
        baseline_lock,
        candidate_lock,
        requested_groups=["develop"],
        targets=[{"name": "deploy-py312", "markers": {"python_version": "3.12"}}],
        graph=OfflineDependencyGraph.from_file("graphs/graph_shared.json"),
    )
    decision = evaluate_decision(report, build_approval_set(cli_groups=["develop", "default"]))
    print(render_admission_report(report, decision))
