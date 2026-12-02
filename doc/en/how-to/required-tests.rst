.. _`required-tests`:

How to prove that release-gate tests actually ran
=================================================

A release gate often cares about a small set of tests -- security checks,
compatibility smoke tests, and so on -- that *must* be part of the run.  The
suite itself is usually a moving target: pipeline filters (``-k``, ``-m``,
``--ignore``, ``--deselect``, ``--last-failed``, a changed ``testpaths``, ...)
and plugins (``pytest-xdist``, ``--stepwise``, custom
``pytest_collection_modifyitems`` mutations, ...) can remove a test from the
run without changing pytest's exit code.  Looking at the final
``passed``/``failed`` summary therefore does not tell you whether a required
test was *executed*.

pytest ships a coverage manifest for exactly this purpose.  List the required
tests by node id, run pytest as usual, and let the plugin report where each
required node id left the pipeline.

Enabling the plugin
-------------------

The plugin is enabled by default under the internal name ``required_tests``.
It does nothing until required tests are configured or a manifest was asked
for, so it does not affect regular runs.  It can be disabled with
``-p no:required_tests``.

.. _required-tests-config:

Configuration
-------------

Required node ids can be given in the configuration file:

.. tab:: toml

    .. code-block:: toml

        # pytest.toml
        [pytest]
        required_tests = [
            "tests/test_auth.py::test_login_rejects_invalid_token",
            "tests/test_sql.py::test_parameterized_query[*]",
        ]
        required_tests_manifest = "required-tests.json"

.. tab:: ini

    .. code-block:: ini

        # pytest.ini
        [pytest]
        required_tests =
            tests/test_auth.py::test_login_rejects_invalid_token
            tests/test_sql.py::test_parameterized_query[*]
        required_tests_manifest = required-tests.json

or on the command line, where repeated ``--required-tests`` options are
additive and take precedence over the ini option:

.. code-block:: bash

    pytest \
        --required-tests=tests/test_auth.py::test_login_rejects_invalid_token \
        --required-tests='tests/test_sql.py::test_parameterized_query[*]' \
        --required-tests-manifest=required-tests.json

``--required-tests-file=PATH`` reads one node id per line (``#`` starts a
comment) and combines with ``--required-tests``.  Both override the
``required_tests`` ini option so a pipeline can pass its own gate list without
inheriting a stale project baseline.  ``--required-tests=@requirements.txt``
is shorthand for reading a file at that point.  A missing
``--required-tests-file`` is reported as a usage error.

.. versionadded:: 9.2
   The ``required_tests`` ini option, the ``--required-tests``,
   ``--required-tests-file`` and ``--required-tests-manifest`` options, and the
   ``required_tests_manifest`` ini option.

Only ``*`` is special in a requirement; brackets from parametrized node ids
(``test[1]``) are matched literally.  Parameterized families are usually
listed with a wildcard (``...::test_name[*]``), which then covers every
generated node id.

.. note::

    Requirements are matched against pytest node ids, never against display
    names.  Two tests that share a display name but live in different modules
    (or classes) therefore stay distinguishable.

Reading the result
------------------

The manifest is a JSON document.  Every requirement gets a ``stage`` and the
list of node ids it resolved to::

    {
      "schema_version": 1,
      "exit_status": 1,
      "exit_status_name": "TESTS_FAILED",
      "collect_only": false,
      "candidates_total": 240,
      "selected_total": 198,
      "required_tests": [
        {
          "requirement": "tests/test_auth.py::test_login_rejects_invalid_token",
          "stage": "ran",
          "matches": [
            {
              "nodeid": "tests/test_auth.py::test_login_rejects_invalid_token",
              "display_name": "test_login_rejects_invalid_token",
              "path": "tests/test_auth.py",
              "stage": "ran",
              "outcome": {"result": "failed", "phase": "call"}
            }
          ]
        },
        {
          "requirement": "tests/test_sql.py::test_parameterized_query[*]",
          "stage": "deselected",
          "matches": [ ... ]
        },
        {
          "requirement": "tests/test_audit.py::test_audit_chain",
          "stage": "not_collected",
          "matches": []
        }
      ],
      "collection_errors": []
    }

``stage`` is one of:

``not_collected``
    The requirement matched no node id that entered the candidate list.
    Typical causes: the file was ignored (``--ignore``,
    ``norecursedirs``/``collect_ignore``, a changed ``testpaths``), the node id
    was misspelled, or collection was limited to another path.  ``matches`` is
    empty, which is the strongest signal that the gate list and the actual
    selection disagree.

``deselected``
    The node id was collected and then removed before the runtest loop:
    ``-k``/``-m`` filtering, ``--deselect``, ``--last-failed``, or a plugin
    mutating ``pytest_collection_modifyitems`` (for example ``--stepwise``).
    A deselected node was never executed.

``not_run``
    The node id survived collection and was scheduled to run, but no runtest
    report was produced -- ``--collect-only``, ``session.shouldstop``/
    ``--maxfail``, an interrupted session, or a crash before that item ran.

``ran``
    At least one runtest report was produced for the node id.  The per-match
    ``outcome`` then names ``result`` (``passed``/``failed``/``skipped``/
    ``xfailed``/``xpassed``) and the phase it came from
    (``setup``/``call``/``teardown``).  A ``failed`` result still counts as
    having run: the gate decides whether a failure is acceptable.

A requirement that resolves to several node ids (a wildcard over a
parameterized family) reports the *earliest* stage of any of its matches, so a
partially deselected family is not reported as fully covered.

The same information is printed in a terminal section named
``required test coverage``, including a ``required coverage incomplete`` line
when at least one requirement is not ``ran``.  The section is written by the
terminal reporter only; with ``-p no:terminal`` read the manifest instead.

Exit status semantics
---------------------

The plugin never changes pytest's exit code: a failed or partially selected
run keeps its usual value (``1`` for test failures, ``5`` for "no tests
collected", and so on), and a fully covered run still returns ``0`` only if
pytest itself is happy.  The manifest records the actual status in
``exit_status``/``exit_status_name``.  The release gate should combine the two
pieces: fail the pipeline when pytest's exit code is non-zero *or* when any
required entry is not ``stage == "ran"``.

Under ``pytest-xdist`` only the controller writes the manifest; workers skip it
to avoid concurrent writes.

.. _required-tests-three-configurations:

Deciding the gate with a local three-configuration example
----------------------------------------------------------

The three "normal" configurations below use one small suite and demonstrate
the three places a requirement can stop.  Save this as ``tests/test_gate.py``
in a scratch directory:

.. code-block:: python

    # tests/test_gate.py
    import pytest

    @pytest.mark.security
    def test_login_rejects_invalid_token():
        pass

    def test_same_name():
        pass

and this as ``tests/test_other.py`` so we have two tests with the same
display name ``test_same_name``:

.. code-block:: python

    # tests/test_other.py
    def test_same_name():
        pass

The gate list is the same in all three runs:

.. code-block:: text

    pytest \
        --required-tests=tests/test_gate.py::test_login_rejects_invalid_token \
        --required-tests=tests/test_other.py::test_same_name \
        --required-tests=tests/test_gate.py::test_same_name \
        --required-tests-manifest=coverage.json

**Configuration 1 -- the requirement is not collected.**  Point pytest at the
other file only:

.. code-block:: pytest

    $ pytest tests/test_other.py \
        --required-tests=tests/test_gate.py::test_login_rejects_invalid_token \
        --required-tests=tests/test_other.py::test_same_name \
        --required-tests=tests/test_gate.py::test_same_name \
        --required-tests-manifest=coverage.json
    ======================== required test coverage ========================
    [not_collected] tests/test_gate.py::test_login_rejects_invalid_token (no matching node id was collected)
    [ran] tests/test_other.py::test_same_name -> passed (call)
    [not_collected] tests/test_gate.py::test_same_name (no matching node id was collected)
    required coverage incomplete: tests/test_gate.py::test_login_rejects_invalid_token; tests/test_gate.py::test_same_name
    required test manifest: coverage.json
    1 passed in 0.00s

``tests/*`` under the first requirement never entered the candidate list, so
its ``matches`` is empty and its stage is ``not_collected``.  Pytest still
exits ``0``.

**Configuration 2 -- collected, then filtered out.**  Select everything but
drop the security test with the ordinary ``-k`` filter:

.. code-block:: pytest

    $ pytest \
        --required-tests=tests/test_gate.py::test_login_rejects_invalid_token \
        --required-tests=tests/test_other.py::test_same_name \
        --required-tests=tests/test_gate.py::test_same_name \
        --required-tests-manifest=coverage.json \
        -k 'not login_rejects_invalid_token'
    ======================== required test coverage ========================
    [deselected] tests/test_gate.py::test_login_rejects_invalid_token
    [ran] tests/test_other.py::test_same_name -> passed (call)
    [ran] tests/test_gate.py::test_same_name -> passed (call)
    required coverage incomplete: tests/test_gate.py::test_login_rejects_invalid_token
    required test manifest: coverage.json
    2 passed, 1 deselected in 0.00s

The security test *was* collected, then removed by ``-k``; its stage is
``deselected``.  Note that both ``test_same_name`` entries report independently
by their node id.

**Configuration 3 -- the requirement ran.**  Remove the filter:

.. code-block:: pytest

    $ pytest \
        --required-tests=tests/test_gate.py::test_login_rejects_invalid_token \
        --required-tests=tests/test_other.py::test_same_name \
        --required-tests=tests/test_gate.py::test_same_name \
        --required-tests-manifest=coverage.json
    ======================== required test coverage ========================
    [ran] tests/test_gate.py::test_login_rejects_invalid_token -> passed (call)
    [ran] tests/test_other.py::test_same_name -> passed (call)
    [ran] tests/test_gate.py::test_same_name -> passed (call)
    required test manifest: coverage.json
    3 passed in 0.00s

Inspect ``coverage.json`` for the machine-readable version; a controller can
then require every ``required_tests[*].stage`` to be ``"ran"``.  The exact
numbers and timings in the terminal output depend on the environment; the
stage labels and node ids are the stable part.

Plugin authors
--------------

The plugin exposes the same data to other plugins through
``config.stash`` under ``_pytest.required_tests.required_tests_plugin_key``
(an instance of ``RequiredTestsPlugin``).  A plugin can call
``plugin._manifest()`` after ``pytest_sessionfinish`` to get the dictionary
without re-reading the JSON file.
