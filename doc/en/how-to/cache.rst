.. _`cache_provider`:
.. _cache:


How to re-run failed tests and maintain state between test runs
===============================================================



Usage
---------

The plugin provides two command line options to rerun failures from the
last ``pytest`` invocation:

* :option:`--lf, --last-failed <--lf>` - to only re-run the failures.
* :option:`--ff, --failed-first <--ff>` - to run the failures first and then the rest of
  the tests.

For cleanup (usually not needed), a :option:`--cache-clear` option allows to remove
all cross-session cache contents ahead of a test run.

Other plugins may access the `config.cache`_ object to set/get
**json encodable** values between ``pytest`` invocations.

.. note::

    This plugin is enabled by default, but can be disabled if needed: see
    :ref:`cmdunregister` (the internal name for this plugin is
    ``cacheprovider``).


Rerunning only failures or failures first
-----------------------------------------------

First, let's create 50 test invocations of which only 2 fail:

.. code-block:: python

    # content of test_50.py
    import pytest


    @pytest.mark.parametrize("i", range(50))
    def test_num(i):
        if i in (17, 25):
            pytest.fail("bad luck")

If you run this for the first time you will see two failures:

.. code-block:: pytest

    $ pytest -q
    .................F.......F........................                   [100%]
    ================================= FAILURES =================================
    _______________________________ test_num[17] _______________________________

    i = 17

        @pytest.mark.parametrize("i", range(50))
        def test_num(i):
            if i in (17, 25):
    >           pytest.fail("bad luck")
    E           Failed: bad luck

    test_50.py:7: Failed
    _______________________________ test_num[25] _______________________________

    i = 25

        @pytest.mark.parametrize("i", range(50))
        def test_num(i):
            if i in (17, 25):
    >           pytest.fail("bad luck")
    E           Failed: bad luck

    test_50.py:7: Failed
    ========================= short test summary info ==========================
    FAILED test_50.py::test_num[17] - Failed: bad luck
    FAILED test_50.py::test_num[25] - Failed: bad luck
    2 failed, 48 passed in 0.12s

If you then run it with :option:`--lf`:

.. code-block:: pytest

    $ pytest --lf
    =========================== test session starts ============================
    platform linux -- Python 3.x.y, pytest-9.x.y, pluggy-1.x.y
    rootdir: /home/sweet/project
    collected 2 items
    run-last-failure: rerun previous 2 failures

    test_50.py FF                                                        [100%]

    ================================= FAILURES =================================
    _______________________________ test_num[17] _______________________________

    i = 17

        @pytest.mark.parametrize("i", range(50))
        def test_num(i):
            if i in (17, 25):
    >           pytest.fail("bad luck")
    E           Failed: bad luck

    test_50.py:7: Failed
    _______________________________ test_num[25] _______________________________

    i = 25

        @pytest.mark.parametrize("i", range(50))
        def test_num(i):
            if i in (17, 25):
    >           pytest.fail("bad luck")
    E           Failed: bad luck

    test_50.py:7: Failed
    ========================= short test summary info ==========================
    FAILED test_50.py::test_num[17] - Failed: bad luck
    FAILED test_50.py::test_num[25] - Failed: bad luck
    ============================ 2 failed in 0.12s =============================

You have run only the two failing tests from the last run, while the 48 passing
tests have not been run ("deselected").

Now, if you run with the :option:`--ff` option, all tests will be run but the first
previous failures will be executed first (as can be seen from the series
of ``FF`` and dots):

.. code-block:: pytest

    $ pytest --ff
    =========================== test session starts ============================
    platform linux -- Python 3.x.y, pytest-9.x.y, pluggy-1.x.y
    rootdir: /home/sweet/project
    collected 50 items
    run-last-failure: rerun previous 2 failures first

    test_50.py FF................................................        [100%]

    ================================= FAILURES =================================
    _______________________________ test_num[17] _______________________________

    i = 17

        @pytest.mark.parametrize("i", range(50))
        def test_num(i):
            if i in (17, 25):
    >           pytest.fail("bad luck")
    E           Failed: bad luck

    test_50.py:7: Failed
    _______________________________ test_num[25] _______________________________

    i = 25

        @pytest.mark.parametrize("i", range(50))
        def test_num(i):
            if i in (17, 25):
    >           pytest.fail("bad luck")
    E           Failed: bad luck

    test_50.py:7: Failed
    ========================= short test summary info ==========================
    FAILED test_50.py::test_num[17] - Failed: bad luck
    FAILED test_50.py::test_num[25] - Failed: bad luck
    ======================= 2 failed, 48 passed in 0.12s =======================

.. _`config.cache`:

New :option:`--nf, --new-first <--nf>` option: run new tests first followed by the rest
of the tests, in both cases tests are also sorted by the file modified time,
with more recent files coming first.

Behavior when no tests failed in the last run
---------------------------------------------

The :option:`--lfnf, --last-failed-no-failures <--lfnf>` option governs the behavior of :option:`--last-failed`.
Determines whether to execute tests when there are no previously (known)
failures or when no cached ``lastfailed`` data was found.

There are two options:

* ``all``:  when there are no known test failures, runs all tests (the full test suite). This is the default.
* ``none``: when there are no known test failures, just emits a message stating this and exit successfully.

Example:

.. code-block:: bash

    pytest --last-failed --last-failed-no-failures all    # runs the full test suite (default behavior)
    pytest --last-failed --last-failed-no-failures none   # runs no tests and exits successfully

The new config.cache object
--------------------------------

.. regendoc:wipe

Plugins or conftest.py support code can get a cached value using the
pytest ``config`` object.  Here is a basic example plugin which
implements a :ref:`fixture <fixture>` which reuses previously created state
across pytest invocations:

.. code-block:: python

    # content of test_caching.py
    import pytest


    def expensive_computation():
        print("running expensive computation...")


    @pytest.fixture
    def mydata(pytestconfig):
        cache = getattr(pytestconfig, "cache", None)
        if cache is None:
            # pytestconfig not having the cache attribute means the
            # cache plugin is disabled.
            expensive_computation()
            return 42

        val = cache.get("example/value", None)
        if val is None:
            expensive_computation()
            val = 42
            cache.set("example/value", val)
        return val


    def test_function(mydata):
        assert mydata == 23

If you run this command for the first time, you can see the print statement:

.. code-block:: pytest

    $ pytest -q
    F                                                                    [100%]
    ================================= FAILURES =================================
    ______________________________ test_function _______________________________

    mydata = 42

        def test_function(mydata):
    >       assert mydata == 23
    E       assert 42 == 23

    test_caching.py:26: AssertionError
    -------------------------- Captured stdout setup ---------------------------
    running expensive computation...
    ========================= short test summary info ==========================
    FAILED test_caching.py::test_function - assert 42 == 23
    1 failed in 0.12s

If you run it a second time, the value will be retrieved from
the cache and nothing will be printed:

.. code-block:: pytest

    $ pytest -q
    F                                                                    [100%]
    ================================= FAILURES =================================
    ______________________________ test_function _______________________________

    mydata = 42

        def test_function(mydata):
    >       assert mydata == 23
    E       assert 42 == 23

    test_caching.py:26: AssertionError
    ========================= short test summary info ==========================
    FAILED test_caching.py::test_function - assert 42 == 23
    1 failed in 0.12s

See the :fixture:`config.cache fixture <cache>` for more details.


Identity-bound checklist markers
---------------------------------

.. versionadded:: 9.3

A plugin that caches a *confirmed checklist* (for example a security
verification checklist that was fully covered in a previous run) can opt into
an optional **identity check**. This is intended for CI machines shared by
several services: two projects may point at the same cache directory and
use the same cache key and the same test names while relying on different
validation options, so a marker confirmed by one project must never be reused
by the other.

The plain ``cache.get``/``cache.set`` API is unchanged, so existing plugins
keep reading and writing their own raw JSON values exactly as before. The
identity-aware methods wrap a marker in a versioned envelope that binds it
to:

* the canonical current project root (``config.rootpath``);
* the configuration file pytest discovered or was given via ``-c``
  (``config.inipath``);
* the result-determining configuration values the plugin declares, such as
  a validation mode read from an ini option.

Store a marker with ``cache.write_checked(key, value, options=...)`` and read
it with ``cache.read_checked(key, options=...)``. The returned
``CheckedCacheEntry`` has a ``status`` that is always one of the following
determinable outcomes:

* ``"match"`` -- a new-format envelope whose root and configuration all
  match the current session; ``entry.matched`` is ``True`` and
  ``entry.value`` is the cached marker.
* ``"missing"`` -- no entry exists at the key.
* ``"corrupt"`` -- the entry cannot be read or parsed, or its identity
  envelope is malformed, unsupported or tampered with.
* ``"legacy"`` -- valid JSON written by an older plugin without an identity
  envelope (a historical, identity-less entry); ``entry.value`` holds the
  raw historical value.
* ``"mismatch"`` -- a new-format envelope bound to another root and/or
  configuration; ``entry.mismatches`` identifies the differing components.

Neither corrupt nor legacy entries raise; a checklist plugin treats every
non-``match`` outcome as "confirm again" and overwrites the entry with a
freshly bound marker.

.. code-block:: python

    KEY = "security/checklist-coverage"
    mode = pytestconfig.getini("checklist_verification")

    entry = cache.read_checked(KEY, options={"checklist_verification": mode})
    if entry.matched:
        marker = entry.value
    else:
        # status is "missing", "corrupt", "legacy" or "mismatch"; in the
        # mismatch case entry.mismatches explains which binding differed.
        marker = {"complete": True, "mode": mode}
        cache.write_checked(
            KEY, marker, options={"checklist_verification": mode}
        )

Refreshing only the entries that use this capability is possible with
``cache.refresh_identity_entries(prefix="security/")`` (the prefix is
optional). It scans the cache values directory and removes recognized
identity envelopes only; ordinary raw values written through ``cache.set``
-- including legacy checklist entries and other plugins' data -- are left
untouched. ``cache.refresh_checked(key)`` removes a single identity-managed
key. The :option:`--cache-clear` option still removes the entire cache
directory contents as before.

The ``testing/test_cache_identity.py`` module covers the corrupt, legacy and
new-format outcomes and verifies the two-shared-projects scenario with the
same key and test name but different validation options.


Inspecting Cache content
------------------------

You can always peek at the content of the cache using the
:option:`--cache-show` command line option:

.. code-block:: pytest

    $ pytest --cache-show
    =========================== test session starts ============================
    platform linux -- Python 3.x.y, pytest-9.x.y, pluggy-1.x.y
    rootdir: /home/sweet/project
    cachedir: /home/sweet/project/.pytest_cache
    --------------------------- cache values for '*' ---------------------------
    cache/lastfailed contains:
      {'test_caching.py::test_function': True}
    cache/nodeids contains:
      ['test_caching.py::test_function']
    example/value contains:
      42

    ========================== no tests ran in 0.12s ===========================

:option:`--cache-show` takes an optional argument to specify a glob pattern for
filtering:

.. code-block:: pytest

    $ pytest --cache-show example/*
    =========================== test session starts ============================
    platform linux -- Python 3.x.y, pytest-9.x.y, pluggy-1.x.y
    rootdir: /home/sweet/project
    cachedir: /home/sweet/project/.pytest_cache
    ----------------------- cache values for 'example/*' -----------------------
    example/value contains:
      42

    ========================== no tests ran in 0.12s ===========================

Clearing Cache content
----------------------

You can instruct pytest to clear all cache files and values
by adding the :option:`--cache-clear` option like this:

.. code-block:: bash

    pytest --cache-clear

This is recommended for invocations from Continuous Integration
servers where isolation and correctness is more important
than speed.


.. _cache stepwise:

Stepwise
--------

As an alternative to :option:`--lf` :option:`-x`, especially for cases where you expect a large part of the test suite will fail, :option:`--sw, --stepwise <--sw>` allows you to fix them one at a time. The test suite will run until the first failure and then stop. At the next invocation, tests will continue from the last failing test and then run until the next failing test. You may use the :option:`--stepwise-skip` option to ignore one failing test and stop the test execution on the second failing test instead. This is useful if you get stuck on a failing test and just want to ignore it until later.  Providing ``--stepwise-skip`` will also enable ``--stepwise`` implicitly.
