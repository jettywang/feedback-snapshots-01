# mypy: disallow-untyped-defs
from __future__ import annotations

from collections.abc import Sequence
import json
from pathlib import Path

from _pytest.cacheprovider import Cache
from _pytest.monkeypatch import MonkeyPatch
from _pytest.pytester import Pytester
from _pytest.stepwise import INVALIDATION_CACHE_ERROR
from _pytest.stepwise import INVALIDATION_COLLECTION_CHANGED
from _pytest.stepwise import INVALIDATION_CONFIG_CHANGED
from _pytest.stepwise import INVALIDATION_RESET
from _pytest.stepwise import STATUS_INHERITED
from _pytest.stepwise import STATUS_NOT_RUN
from _pytest.stepwise import STATUS_RUN
from _pytest.stepwise import STEPWISE_CACHE_DIR
from _pytest.stepwise import STEPWISE_COVERAGE_CACHE_DIR
import pytest


@pytest.fixture
def stepwise_pytester(pytester: Pytester) -> Pytester:
    # Rather than having to modify our testfile between tests, we introduce
    # a flag for whether or not the second test should fail.
    pytester.makeconftest(
        """
def pytest_addoption(parser):
    group = parser.getgroup('general')
    group.addoption('--fail', action='store_true', dest='fail')
    group.addoption('--fail-last', action='store_true', dest='fail_last')
"""
    )

    # Create a simple test suite.
    pytester.makepyfile(
        test_a="""
def test_success_before_fail():
    assert 1

def test_fail_on_flag(request):
    assert not request.config.getvalue('fail')

def test_success_after_fail():
    assert 1

def test_fail_last_on_flag(request):
    assert not request.config.getvalue('fail_last')

def test_success_after_last_fail():
    assert 1
"""
    )

    pytester.makepyfile(
        test_b="""
def test_success():
    assert 1
"""
    )

    # customize cache directory so we don't use the tox's cache directory, which makes tests in this module flaky
    pytester.makeini(
        """
        [pytest]
        cache_dir = .cache
    """
    )

    return pytester


@pytest.fixture
def error_pytester(pytester: Pytester) -> Pytester:
    pytester.makepyfile(
        test_a="""
def test_error(nonexisting_fixture):
    assert 1

def test_success_after_fail():
    assert 1
"""
    )

    return pytester


@pytest.fixture
def broken_pytester(pytester: Pytester) -> Pytester:
    pytester.makepyfile(
        working_testfile="def test_proper(): assert 1", broken_testfile="foobar"
    )
    return pytester


def _strip_resource_warnings(lines: Sequence[str]) -> Sequence[str]:
    # Strip unreliable ResourceWarnings, so no-output assertions on stderr can work.
    # (https://github.com/pytest-dev/pytest/issues/5088)
    return [
        x
        for x in lines
        if not x.startswith(("Exception ignored in:", "ResourceWarning"))
    ]


def test_run_without_stepwise(stepwise_pytester: Pytester) -> None:
    result = stepwise_pytester.runpytest("-v", "--strict-markers", "--fail")
    result.stdout.fnmatch_lines(["*test_success_before_fail PASSED*"])
    result.stdout.fnmatch_lines(["*test_fail_on_flag FAILED*"])
    result.stdout.fnmatch_lines(["*test_success_after_fail PASSED*"])


def test_stepwise_output_summary(pytester: Pytester) -> None:
    pytester.makepyfile(
        """
        import pytest
        @pytest.mark.parametrize("expected", [True, True, True, True, False])
        def test_data(expected):
            assert expected
        """
    )
    result = pytester.runpytest("-v", "--stepwise")
    result.stdout.fnmatch_lines(["stepwise: no previously failed tests, not skipping."])
    result = pytester.runpytest("-v", "--stepwise")
    result.stdout.fnmatch_lines(
        [
            "stepwise: skipping 4 already passed items (cache from * ago, use --sw-reset to discard).",
            "*1 failed, 4 deselected*",
        ]
    )


def test_fail_and_continue_with_stepwise(stepwise_pytester: Pytester) -> None:
    # Run the tests with a failing second test.
    result = stepwise_pytester.runpytest(
        "-v", "--strict-markers", "--stepwise", "--fail"
    )
    assert _strip_resource_warnings(result.stderr.lines) == []

    stdout = result.stdout.str()
    # Make sure we stop after first failing test.
    assert "test_success_before_fail PASSED" in stdout
    assert "test_fail_on_flag FAILED" in stdout
    assert "test_success_after_fail" not in stdout

    # "Fix" the test that failed in the last run and run it again.
    result = stepwise_pytester.runpytest("-v", "--strict-markers", "--stepwise")
    assert _strip_resource_warnings(result.stderr.lines) == []

    stdout = result.stdout.str()
    # Make sure the latest failing test runs and then continues.
    assert "test_success_before_fail" not in stdout
    assert "test_fail_on_flag PASSED" in stdout
    assert "test_success_after_fail PASSED" in stdout


@pytest.mark.parametrize("stepwise_skip", ["--stepwise-skip", "--sw-skip"])
def test_run_with_skip_option(stepwise_pytester: Pytester, stepwise_skip: str) -> None:
    result = stepwise_pytester.runpytest(
        "-v",
        "--strict-markers",
        "--stepwise",
        stepwise_skip,
        "--fail",
        "--fail-last",
    )
    assert _strip_resource_warnings(result.stderr.lines) == []

    stdout = result.stdout.str()
    # Make sure first fail is ignore and second fail stops the test run.
    assert "test_fail_on_flag FAILED" in stdout
    assert "test_success_after_fail PASSED" in stdout
    assert "test_fail_last_on_flag FAILED" in stdout
    assert "test_success_after_last_fail" not in stdout


def test_fail_on_errors(error_pytester: Pytester) -> None:
    result = error_pytester.runpytest("-v", "--strict-markers", "--stepwise")

    assert _strip_resource_warnings(result.stderr.lines) == []
    stdout = result.stdout.str()

    assert "test_error ERROR" in stdout
    assert "test_success_after_fail" not in stdout


def test_change_testfile(stepwise_pytester: Pytester) -> None:
    result = stepwise_pytester.runpytest(
        "-v", "--strict-markers", "--stepwise", "--fail", "test_a.py"
    )
    assert _strip_resource_warnings(result.stderr.lines) == []

    stdout = result.stdout.str()
    assert "test_fail_on_flag FAILED" in stdout

    # Make sure the second test run starts from the beginning, since the
    # test to continue from does not exist in testfile_b.
    result = stepwise_pytester.runpytest(
        "-v", "--strict-markers", "--stepwise", "test_b.py"
    )
    assert _strip_resource_warnings(result.stderr.lines) == []

    stdout = result.stdout.str()
    assert "test_success PASSED" in stdout


@pytest.mark.parametrize("broken_first", [True, False])
def test_stop_on_collection_errors(
    broken_pytester: Pytester, broken_first: bool
) -> None:
    """Stop during collection errors. Broken test first or broken test last
    actually surfaced a bug (#5444), so we test both situations."""
    files = ["working_testfile.py", "broken_testfile.py"]
    if broken_first:
        files.reverse()
    result = broken_pytester.runpytest("-v", "--strict-markers", "--stepwise", *files)
    result.stdout.fnmatch_lines("*error during collection*")


def test_xfail_handling(pytester: Pytester, monkeypatch: MonkeyPatch) -> None:
    """Ensure normal xfail is ignored, and strict xfail interrupts the session in sw mode

    (#5547)
    """
    monkeypatch.setattr("sys.dont_write_bytecode", True)

    contents = """
        import pytest
        def test_a(): pass

        @pytest.mark.xfail(strict={strict})
        def test_b(): assert {assert_value}

        def test_c(): pass
        def test_d(): pass
    """
    pytester.makepyfile(contents.format(assert_value="0", strict="False"))
    result = pytester.runpytest("--sw", "-v")
    result.stdout.fnmatch_lines(
        [
            "*::test_a PASSED *",
            "*::test_b XFAIL *",
            "*::test_c PASSED *",
            "*::test_d PASSED *",
            "* 3 passed, 1 xfailed in *",
        ]
    )

    pytester.makepyfile(contents.format(assert_value="1", strict="True"))
    result = pytester.runpytest("--sw", "-v")
    result.stdout.fnmatch_lines(
        [
            "*::test_a PASSED *",
            "*::test_b FAILED *",
            "* Interrupted*",
            "* 1 failed, 1 passed in *",
        ]
    )

    pytester.makepyfile(contents.format(assert_value="0", strict="True"))
    result = pytester.runpytest("--sw", "-v")
    result.stdout.fnmatch_lines(
        [
            "*::test_b XFAIL *",
            "*::test_c PASSED *",
            "*::test_d PASSED *",
            "* 2 passed, 1 deselected, 1 xfailed in *",
        ]
    )


def test_stepwise_skip_is_independent(pytester: Pytester) -> None:
    pytester.makepyfile(
        """
        def test_one():
            assert False

        def test_two():
            assert False

        def test_three():
            assert False

        """
    )
    result = pytester.runpytest("--tb", "no", "--stepwise-skip")
    result.assert_outcomes(failed=2)
    result.stdout.fnmatch_lines(
        [
            "FAILED test_stepwise_skip_is_independent.py::test_one - assert False",
            "FAILED test_stepwise_skip_is_independent.py::test_two - assert False",
            "*Interrupted: Test failed, continuing from this test next run.*",
        ]
    )


def test_sw_skip_help(pytester: Pytester) -> None:
    result = pytester.runpytest("-h")
    result.stdout.fnmatch_lines("*Implicitly enables --stepwise.")


def test_stepwise_xdist_dont_store_lastfailed(pytester: Pytester) -> None:
    pytester.makefile(
        ext=".ini",
        pytest=f"[pytest]\ncache_dir = {pytester.path}\n",
    )

    pytester.makepyfile(
        conftest="""
import pytest

@pytest.hookimpl(tryfirst=True)
def pytest_configure(config) -> None:
    config.workerinput = True
"""
    )
    pytester.makepyfile(
        test_one="""
def test_one():
    assert False
"""
    )
    result = pytester.runpytest("--stepwise")
    assert result.ret == pytest.ExitCode.INTERRUPTED

    stepwise_cache_file = (
        pytester.path / Cache._CACHE_PREFIX_VALUES / STEPWISE_CACHE_DIR
    )
    assert not Path(stepwise_cache_file).exists()


def test_disabled_stepwise_xdist_dont_clear_cache(pytester: Pytester) -> None:
    pytester.makefile(
        ext=".ini",
        pytest=f"[pytest]\ncache_dir = {pytester.path}\n",
    )

    stepwise_cache_file = (
        pytester.path / Cache._CACHE_PREFIX_VALUES / STEPWISE_CACHE_DIR
    )
    stepwise_cache_dir = stepwise_cache_file.parent
    stepwise_cache_dir.mkdir(exist_ok=True, parents=True)

    stepwise_cache_file_relative = f"{Cache._CACHE_PREFIX_VALUES}/{STEPWISE_CACHE_DIR}"

    expected_value = '"test_one.py::test_one"'
    content = {f"{stepwise_cache_file_relative}": expected_value}

    pytester.makefile(ext="", **content)

    pytester.makepyfile(
        conftest="""
import pytest

@pytest.hookimpl(tryfirst=True)
def pytest_configure(config) -> None:
    config.workerinput = True
"""
    )
    pytester.makepyfile(
        test_one="""
def test_one():
    assert True
"""
    )
    result = pytester.runpytest()
    assert result.ret == 0

    assert Path(stepwise_cache_file).exists()
    with stepwise_cache_file.open(encoding="utf-8") as file_handle:
        observed_value = file_handle.readlines()
    assert [expected_value] == observed_value


def test_do_not_reset_cache_if_disabled(pytester: Pytester) -> None:
    """
    If pytest is run without --stepwise, do not clear the stepwise cache.

    Keeping the cache around is important for this workflow:

    1. Run tests with --stepwise
    2. Stop at the failing test, and iterate over it changing the code and running it in isolation
    (in the IDE for example).
    3. Run tests with --stepwise again - at this point we expect to start from the failing test, which should now pass,
       and continue with the next tests.
    """
    pytester.makepyfile(
        """
        def test_1(): pass
        def test_2(): assert False
        def test_3(): pass
        """
    )
    result = pytester.runpytest("--stepwise")
    result.stdout.fnmatch_lines(
        [
            "*::test_2 - assert False*",
            "*failed, continuing from this test next run*",
            "=* 1 failed, 1 passed in *",
        ]
    )

    # Run a specific test without passing `--stepwise`.
    result = pytester.runpytest("-k", "test_1")
    result.stdout.fnmatch_lines(["*1 passed*"])

    # Running with `--stepwise` should continue from the last failing test.
    result = pytester.runpytest("--stepwise")
    result.stdout.fnmatch_lines(
        [
            "stepwise: skipping 1 already passed items (cache from *, use --sw-reset to discard).",
            "*::test_2 - assert False*",
            "*failed, continuing from this test next run*",
            "=* 1 failed, 1 deselected in *",
        ]
    )


def test_reset(pytester: Pytester) -> None:
    pytester.makepyfile(
        """
        def test_1(): pass
        def test_2(): assert False
        def test_3(): pass
        """
    )
    result = pytester.runpytest("--stepwise", "-v")
    result.stdout.fnmatch_lines(
        [
            "stepwise: no previously failed tests, not skipping.",
            "*::test_1 *PASSED*",
            "*::test_2 *FAILED*",
            "*failed, continuing from this test next run*",
            "* 1 failed, 1 passed in *",
        ]
    )

    result = pytester.runpytest("--stepwise", "-v")
    result.stdout.fnmatch_lines(
        [
            "stepwise: skipping 1 already passed items (cache from *, use --sw-reset to discard).",
            "*::test_2 *FAILED*",
            "*failed, continuing from this test next run*",
            "* 1 failed, 1 deselected in *",
        ]
    )

    # Running with --stepwise-reset restarts the stepwise workflow.
    result = pytester.runpytest("-v", "--stepwise-reset")
    result.stdout.fnmatch_lines(
        [
            "stepwise: resetting state, not skipping.",
            "*::test_1 *PASSED*",
            "*::test_2 *FAILED*",
            "*failed, continuing from this test next run*",
            "* 1 failed, 1 passed in *",
        ]
    )


def test_change_test_count(pytester: Pytester) -> None:
    # Run initially with 3 tests.
    pytester.makepyfile(
        """
        def test_1(): pass
        def test_2(): assert False
        def test_3(): pass
        """
    )
    result = pytester.runpytest("--stepwise", "-v")
    result.stdout.fnmatch_lines(
        [
            "stepwise: no previously failed tests, not skipping.",
            "*::test_1 *PASSED*",
            "*::test_2 *FAILED*",
            "*failed, continuing from this test next run*",
            "* 1 failed, 1 passed in *",
        ]
    )

    # Change the number of tests: the collected nodeid set changes, so the
    # inherited coverage is declared invalid instead of being skipped from.
    pytester.makepyfile(
        """
        def test_1(): pass
        def test_2(): assert False
        def test_3(): pass
        def test_4(): pass
        """
    )
    result = pytester.runpytest("--stepwise", "-v")
    result.stdout.fnmatch_lines(
        [
            "stepwise: collected nodeids changed (1 added), coverage cannot be inherited.*",
            "*::test_1 *PASSED*",
            "*::test_2 *FAILED*",
            "*failed, continuing from this test next run*",
            "* 1 failed, 1 passed in *",
        ]
    )

    # Fix the failing test and run again with the same collection: the new
    # cycle accumulates coverage again and skips the already passed prefix.
    pytester.makepyfile(
        """
        def test_1(): pass
        def test_2(): pass
        def test_3(): pass
        def test_4(): pass
        """
    )
    result = pytester.runpytest("--stepwise", "-v")
    result.stdout.fnmatch_lines(
        [
            "stepwise: skipping 1 already passed items (cache from *, use --sw-reset to discard).",
            "*::test_2 *PASSED*",
            "*::test_3 *PASSED*",
            "*::test_4 *PASSED*",
            "* 3 passed, 1 deselected in *",
        ]
    )


def test_cache_error(pytester: Pytester) -> None:
    pytester.makepyfile(
        """
        def test_1(): pass
        """
    )
    # Run stepwise normally to generate the cache information.
    result = pytester.runpytest("--stepwise", "-v")
    result.stdout.fnmatch_lines(
        [
            "stepwise: no previously failed tests, not skipping.",
            "*::test_1 *PASSED*",
            "* 1 passed in *",
        ]
    )

    # Corrupt the cache.
    cache_file = pytester.path / f".pytest_cache/v/{STEPWISE_CACHE_DIR}"
    assert cache_file.is_file()
    cache_file.write_text(json.dumps({"invalid": True}), encoding="UTF-8")

    # Check we run as if the cache did not exist, but also show an error message.
    result = pytester.runpytest("--stepwise", "-v")
    result.stdout.fnmatch_lines(
        [
            "stepwise: error reading cache, discarding (KeyError: *",
            "stepwise: no previously failed tests, not skipping.",
            "*::test_1 *PASSED*",
            "* 1 passed in *",
        ]
    )


# ---------------------------------------------------------------------------
# Coverage tracking: run / inherited / not-run classification, nodeid-order
# and configuration based invalidation, and the machine-readable report that
# release pipelines use to detect when accumulated coverage is no longer
# trustworthy.
# ---------------------------------------------------------------------------


def _coverage_report(pytester: Pytester) -> dict:
    report_path = (
        pytester.path
        / ".pytest_cache"
        / Cache._CACHE_PREFIX_VALUES
        / STEPWISE_COVERAGE_CACHE_DIR
    )
    assert report_path.is_file()
    return json.loads(report_path.read_text(encoding="UTF-8"))


def _stepwise_cache(pytester: Pytester) -> dict:
    cache_path = (
        pytester.path
        / ".pytest_cache"
        / Cache._CACHE_PREFIX_VALUES
        / STEPWISE_CACHE_DIR
    )
    assert cache_path.is_file()
    return json.loads(cache_path.read_text(encoding="UTF-8"))


def _classification(report: dict) -> dict[str, str]:
    classes = {}
    for nodeid in report["run_nodeids"]:
        classes[nodeid] = STATUS_RUN
    for nodeid in report["inherited_nodeids"]:
        classes[nodeid] = STATUS_INHERITED
    for nodeid in report["not_run_nodeids"]:
        classes[nodeid] = STATUS_NOT_RUN
    return classes


def test_coverage_report_clean_exit(pytester: Pytester) -> None:
    """A full, passing run classifies every collected nodeid as run."""
    pytester.makepyfile(
        test_clean="""
        def test_one(): pass
        def test_two(): pass
        def test_three(): pass
        """
    )
    result = pytester.runpytest("--stepwise", "-q")
    result.assert_outcomes(passed=3)

    report = _coverage_report(pytester)
    nodeids = [
        "test_clean.py::test_one",
        "test_clean.py::test_two",
        "test_clean.py::test_three",
    ]
    assert report["coverage_valid"] is True
    assert report["invalidation_reason"] is None
    assert report["stop_stage"] == "complete"
    assert report["exit_status"] == 0
    # The report preserves the actually collected nodeid order.
    assert report["collected_nodeids"] == nodeids
    assert report["run_nodeids"] == nodeids
    assert report["inherited_nodeids"] == []
    assert report["not_run_nodeids"] == []
    assert set(_classification(report).values()) == {STATUS_RUN}
    assert report["classification"] == {nodeid: STATUS_RUN for nodeid in nodeids}


def test_coverage_report_mid_failure_keeps_stop_stage(pytester: Pytester) -> None:
    """An interrupted run records the stop stage and the never-run tail."""
    pytester.makepyfile(
        test_mid="""
        def test_one(): pass
        def test_two(): pass
        def test_three(): assert False
        def test_four(): pass
        def test_five(): pass
        """
    )
    result = pytester.runpytest("--stepwise", "-q")
    assert result.ret == pytest.ExitCode.INTERRUPTED

    report = _coverage_report(pytester)
    assert report["stop_stage"] == "interrupted"
    assert report["exit_status"] == pytest.ExitCode.INTERRUPTED
    assert report["coverage_valid"] is True
    # The failing test itself did run; only the tail never executed.
    assert report["run_nodeids"] == [
        "test_mid.py::test_one",
        "test_mid.py::test_two",
        "test_mid.py::test_three",
    ]
    assert report["not_run_nodeids"] == [
        "test_mid.py::test_four",
        "test_mid.py::test_five",
    ]
    assert report["inherited_nodeids"] == []
    assert report["classification"]["test_mid.py::test_five"] == STATUS_NOT_RUN
    assert report["classification"]["test_mid.py::test_three"] == STATUS_RUN


def test_coverage_inherited_on_resume(pytester: Pytester) -> None:
    """Resuming a cycle inherits the passed prefix and keeps running the rest."""
    pytester.makepyfile(
        test_resume="""
        def test_one(): pass
        def test_two(): pass
        def test_three(request):
            assert not request.config.getvalue("make_fail")
        def test_four(): pass
        """
    )
    pytester.makeconftest(
        """
        def pytest_addoption(parser):
            parser.getgroup("general").addoption(
                "--make-fail", action="store_true", dest="make_fail"
            )
        """
    )
    # First run stops at test_three.
    pytester.runpytest("--stepwise", "--make-fail", "-q")
    first = _coverage_report(pytester)
    assert first["stop_stage"] == "interrupted"
    assert first["not_run_nodeids"] == [
        "test_resume.py::test_four",
    ]

    # Resume without the behavioural flag: the prefix is inherited, the rest
    # runs, and the cycle completes with full coverage.
    result = pytester.runpytest("--stepwise", "-q")
    result.assert_outcomes(passed=2, deselected=2)

    report = _coverage_report(pytester)
    assert report["coverage_valid"] is True
    assert report["stop_stage"] == "complete"
    assert report["inherited_nodeids"] == [
        "test_resume.py::test_one",
        "test_resume.py::test_two",
    ]
    assert report["run_nodeids"] == [
        "test_resume.py::test_three",
        "test_resume.py::test_four",
    ]
    assert report["not_run_nodeids"] == []
    classes = _classification(report)
    assert classes["test_resume.py::test_one"] == STATUS_INHERITED
    assert classes["test_resume.py::test_three"] == STATUS_RUN


def test_coverage_invalidated_on_collection_change(pytester: Pytester) -> None:
    """A changed collected nodeid set invalidates inheritance, not the run."""
    pytester.makepyfile(
        test_change="""
        def test_one(): pass
        def test_two(): pass
        """
    )
    pytester.runpytest("--stepwise", "-q")

    pytester.makepyfile(
        test_change="""
        def test_one(): pass
        def test_two(): pass
        def test_three(): pass
        """
    )
    result = pytester.runpytest("--stepwise", "-q")
    # The remaining regression still runs in full despite the invalidation.
    result.assert_outcomes(passed=3)

    report = _coverage_report(pytester)
    assert report["coverage_valid"] is False
    assert report["invalidation_reason"] == INVALIDATION_COLLECTION_CHANGED
    assert report["run_nodeids"] == [
        "test_change.py::test_one",
        "test_change.py::test_two",
        "test_change.py::test_three",
    ]
    assert report["inherited_nodeids"] == []
    assert report["invalidation_message"] is not None
    assert "collected nodeids changed" in report["invalidation_message"]


def test_coverage_invalidated_on_keyword_filter(pytester: Pytester) -> None:
    """A -k filter reshapes collection and therefore invalidates coverage."""
    pytester.makepyfile(
        test_k="""
        def test_one(): pass
        def test_two(): pass
        def test_three(): pass
        """
    )
    pytester.runpytest("--stepwise", "-q")
    result = pytester.runpytest("--stepwise", "-k", "one", "-q")
    result.assert_outcomes(passed=1)

    report = _coverage_report(pytester)
    assert report["coverage_valid"] is False
    assert report["invalidation_reason"] == INVALIDATION_COLLECTION_CHANGED
    assert report["collected_nodeids"] == ["test_k.py::test_one"]


def test_coverage_invalidated_by_foreign_cache(pytester: Pytester) -> None:
    """Identical nodeids from another project cannot inherit coverage."""
    contents = """
    def test_one(): pass
    def test_two(): pass
    """
    pytester.makepyfile(test_foreign=contents)
    pytester.runpytest("--stepwise", "-q")
    original = _stepwise_cache(pytester)

    # Reuse the very same nodeids but pretend a different project produced the
    # cache by mutating the stored configuration fingerprint.
    original["config_fingerprint"] = "0" * 64
    cache_path = (
        pytester.path
        / ".pytest_cache"
        / Cache._CACHE_PREFIX_VALUES
        / STEPWISE_CACHE_DIR
    )
    cache_path.write_text(json.dumps(original), encoding="UTF-8")

    result = pytester.runpytest("--stepwise", "-q")
    result.assert_outcomes(passed=2)

    report = _coverage_report(pytester)
    assert report["coverage_valid"] is False
    assert report["invalidation_reason"] == INVALIDATION_CONFIG_CHANGED
    assert report["inherited_nodeids"] == []
    assert report["invalidation_message"] is not None
    assert "project or configuration changed" in report["invalidation_message"]


def test_coverage_recovers_after_invalidation(pytester: Pytester) -> None:
    """A stable collection after invalidation starts a fresh valid cycle."""
    pytester.makepyfile(
        test_recover="""
        def test_one(): pass
        def test_two(): pass
        """
    )
    pytester.runpytest("--stepwise", "-q")
    pytester.makepyfile(
        test_recover="""
        def test_one(): pass
        def test_two(): pass
        def test_three(): pass
        """
    )
    pytester.runpytest("--stepwise", "-q")
    assert _coverage_report(pytester)["coverage_valid"] is False

    # Same collection again: the new cycle is valid and accumulates normally.
    pytester.runpytest("--stepwise", "-q")
    report = _coverage_report(pytester)
    assert report["coverage_valid"] is True
    assert report["invalidation_reason"] is None


def test_coverage_reset_invalidates(pytester: Pytester) -> None:
    """Explicit --sw-reset marks inherited coverage as unusable."""
    pytester.makepyfile(
        test_reset_cov="""
        def test_one(): pass
        def test_two(): assert False
        """
    )
    pytester.runpytest("--stepwise", "-q")
    result = pytester.runpytest("--stepwise-reset", "-q")
    assert result.ret == pytest.ExitCode.INTERRUPTED

    report = _coverage_report(pytester)
    assert report["coverage_valid"] is False
    assert report["invalidation_reason"] == INVALIDATION_RESET


def test_coverage_terminal_summary(pytester: Pytester) -> None:
    pytester.makepyfile(
        test_summary="""
        def test_one(): pass
        def test_two(): pass
        """
    )
    result = pytester.runpytest("--stepwise", "-q")
    result.stdout.fnmatch_lines(
        ["*stepwise coverage: 2 run, 0 inherited, 0 not-run*"]
    )


def test_release_gate_detects_invalid_coverage(pytester: Pytester) -> None:
    """A release program treats coverage_valid=false / non-empty not-run as a
    blocker, and a complete valid report as releasable."""
    pytester.makepyfile(
        test_gate="""
        def test_one(): pass
        def test_two(): pass
        def test_three(): assert False
        """
    )
    pytester.runpytest("--stepwise", "-q")

    # Gate helper mirroring what a release pipeline would implement.
    def gate(report: dict) -> bool:
        return (
            report["coverage_valid"]
            and not report["not_run_nodeids"]
            and report["stop_stage"] == "complete"
        )

    interrupted = _coverage_report(pytester)
    assert gate(interrupted) is False  # interrupted, not-run nodeids remain.

    pytester.makepyfile(
        test_gate="""
        def test_one(): pass
        def test_two(): pass
        def test_three(): pass
        """
    )
    pytester.runpytest("--stepwise", "-q")
    complete = _coverage_report(pytester)
    assert gate(complete) is True


def test_coverage_accepts_legacy_cache_without_new_fields(pytester: Pytester) -> None:
    """A cache written by an older pytest lacks the coverage fields but loads."""
    pytester.makepyfile(
        test_legacy="""
        def test_one(): pass
        def test_two(): pass
        """
    )
    cache_dir = pytester.path / ".pytest_cache" / Cache._CACHE_PREFIX_VALUES / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "stepwise").write_text(
        json.dumps(
            {
                "last_failed": None,
                "last_test_count": 2,
                "last_cache_date_str": "2026-01-01T00:00:00",
            }
        ),
        encoding="UTF-8",
    )

    result = pytester.runpytest("--stepwise", "-q")
    result.assert_outcomes(passed=2)

    report = _coverage_report(pytester)
    assert report["coverage_valid"] is True
    assert report["run_nodeids"] == [
        "test_legacy.py::test_one",
        "test_legacy.py::test_two",
    ]


def test_coverage_corrupt_cache_is_flagged_invalid(pytester: Pytester) -> None:
    """A cache that cannot be parsed is reported invalid with a reason."""
    pytester.makepyfile(test_corrupt="def test_one(): pass\n")
    pytester.runpytest("--stepwise", "-q")

    cache_path = (
        pytester.path
        / ".pytest_cache"
        / Cache._CACHE_PREFIX_VALUES
        / STEPWISE_CACHE_DIR
    )
    cache_path.write_text(json.dumps({"invalid": True}), encoding="UTF-8")

    pytester.runpytest("--stepwise", "-q")
    report = _coverage_report(pytester)
    assert report["coverage_valid"] is False
    assert report["invalidation_reason"] == INVALIDATION_CACHE_ERROR
