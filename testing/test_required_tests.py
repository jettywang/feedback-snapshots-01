"""Tests for the built-in required-tests coverage plugin."""

from __future__ import annotations

import json

from _pytest.config import ExitCode
from _pytest.pytester import Pytester


SECURITY_SUITE = """
    import pytest

    @pytest.mark.security
    def test_required_security_gate():
        pass

    @pytest.mark.security
    def test_second_security_gate():
        pass

    def test_same_name():
        pass
"""

OTHER_SUITE = """
    def test_same_name():
        pass
"""

CONFTEST_DROP = """
    import pytest

    def pytest_addoption(parser):
        parser.addoption("--drop-second", action="store_true", default=False)

    def pytest_collection_modifyitems(config, items):
        if config.getoption("drop_second"):
            dropped = [item for item in items if "second" in item.nodeid]
            config.hook.pytest_deselected(items=dropped)
            items[:] = [item for item in items if item not in dropped]
"""


def _setup_suite(pytester: Pytester) -> None:
    pytester.makepyfile(test_security=SECURITY_SUITE, test_other=OTHER_SUITE)
    pytester.makeconftest(CONFTEST_DROP)
    pytester.makeini(
        """
        [pytest]
        required_tests =
            test_security.py::test_required_security_gate
            test_security.py::test_second_security_gate
            test_other.py::test_same_name
            test_security.py::test_same_name
        """
    )


def _manifest(pytester: Pytester, name: str = "coverage.json") -> dict:
    return json.loads(pytester.path.joinpath(name).read_text(encoding="utf-8"))


def _stages(manifest: dict) -> dict[str, str]:
    return {row["requirement"]: row["stage"] for row in manifest["required_tests"]}


def test_required_tests_run(pytester: Pytester) -> None:
    _setup_suite(pytester)
    result = pytester.runpytest("--required-tests-manifest=coverage.json")
    assert result.ret == ExitCode.OK
    result.stdout.fnmatch_lines(["*required test coverage*"])
    stages = _stages(_manifest(pytester))
    assert stages == {
        "test_security.py::test_required_security_gate": "ran",
        "test_security.py::test_second_security_gate": "ran",
        "test_other.py::test_same_name": "ran",
        "test_security.py::test_same_name": "ran",
    }


def test_required_tests_not_collected(pytester: Pytester) -> None:
    _setup_suite(pytester)
    result = pytester.runpytest(
        "test_other.py", "--required-tests-manifest=coverage.json"
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    stages = _stages(manifest)
    assert stages["test_security.py::test_required_security_gate"] == "not_collected"
    assert stages["test_other.py::test_same_name"] == "ran"
    row = manifest["required_tests"][0]
    assert row["matches"] == []


def test_required_tests_deselected(pytester: Pytester) -> None:
    _setup_suite(pytester)
    result = pytester.runpytest(
        "-k", "not second", "--required-tests-manifest=coverage.json"
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    stages = _stages(manifest)
    assert stages["test_security.py::test_required_security_gate"] == "ran"
    assert stages["test_security.py::test_second_security_gate"] == "deselected"
    assert stages["test_security.py::test_same_name"] == "ran"


def test_plugin_deselect_reports_deselected_stage(pytester: Pytester) -> None:
    _setup_suite(pytester)
    result = pytester.runpytest(
        "--drop-second", "--required-tests-manifest=coverage.json"
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    rows = {row["requirement"]: row for row in manifest["required_tests"]}
    assert rows["test_security.py::test_second_security_gate"]["stage"] == "deselected"


def test_same_display_name_uses_nodeid(pytester: Pytester) -> None:
    _setup_suite(pytester)
    result = pytester.runpytest(
        "--required-tests-manifest=coverage.json", "-v"
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    rows = {
        row["requirement"]: row for row in manifest["required_tests"]
        if row["requirement"].endswith("::test_same_name")
    }
    assert set(rows) == {
        "test_other.py::test_same_name",
        "test_security.py::test_same_name",
    }
    for requirement, row in rows.items():
        assert [match["nodeid"] for match in row["matches"]] == [requirement]
        assert row["matches"][0]["display_name"] == "test_same_name"


def test_exit_status_unchanged_by_requirements(pytester: Pytester) -> None:
    pytester.makepyfile(
        test_exit_status_unchanged_by_requirements="def test_fails(): assert False"
    )
    result = pytester.runpytest(
        "--required-tests="
        "test_exit_status_unchanged_by_requirements.py::test_fails",
        "--required-tests-manifest=coverage.json",
    )
    assert result.ret == ExitCode.TESTS_FAILED
    manifest = _manifest(pytester)
    assert manifest["exit_status"] == int(ExitCode.TESTS_FAILED)
    assert manifest["exit_status_name"] == "TESTS_FAILED"
    assert (
        manifest["required_tests"][0]["matches"][0]["outcome"]
        == {"result": "failed", "phase": "call"}
    )


def test_no_tests_collected_keeps_pytest_exit_code(pytester: Pytester) -> None:
    pytester.makepyfile(test_one="def test_one(): pass")
    result = pytester.runpytest(
        "--required-tests=test_one.py::test_one",
        "--required-tests-manifest=coverage.json",
        "-k",
        "nothing_matches",
    )
    assert result.ret == ExitCode.NO_TESTS_COLLECTED
    manifest = _manifest(pytester)
    assert manifest["exit_status"] == int(ExitCode.NO_TESTS_COLLECTED)
    assert _stages(manifest)["test_one.py::test_one"] == "deselected"


def test_collect_only_marks_not_run(pytester: Pytester) -> None:
    _setup_suite(pytester)
    result = pytester.runpytest(
        "--collect-only", "--required-tests-manifest=coverage.json"
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    assert manifest["collect_only"] is True
    assert _stages(manifest) == {
        "test_security.py::test_required_security_gate": "not_run",
        "test_security.py::test_second_security_gate": "not_run",
        "test_other.py::test_same_name": "not_run",
        "test_security.py::test_same_name": "not_run",
    }


def test_wildcard_matches_parameters(pytester: Pytester) -> None:
    pytester.makepyfile(
        test_param="""
        import pytest

        @pytest.mark.parametrize("value", [1, 2])
        def test_param(value):
            pass
        """
    )
    result = pytester.runpytest(
        "--required-tests=test_param.py::test_param[*]",
        "--required-tests-manifest=coverage.json",
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    matches = manifest["required_tests"][0]["matches"]
    assert {match["nodeid"] for match in matches} == {
        "test_param.py::test_param[1]",
        "test_param.py::test_param[2]",
    }


def test_cli_overrides_ini(pytester: Pytester) -> None:
    _setup_suite(pytester)
    result = pytester.runpytest(
        "--required-tests=test_other.py::test_same_name",
        "--required-tests-manifest=coverage.json",
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    assert [row["requirement"] for row in manifest["required_tests"]] == [
        "test_other.py::test_same_name"
    ]


def test_cli_file_reference_and_file_option(pytester: Pytester) -> None:
    _setup_suite(pytester)
    pytester.path.joinpath("required.txt").write_text(
        "# one per line\ntest_security.py::test_required_security_gate\n",
        encoding="utf-8",
    )
    result = pytester.runpytest(
        "--required-tests-file=required.txt",
        "--required-tests=test_other.py::test_same_name",
        "--required-tests-manifest=coverage.json",
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    assert [row["requirement"] for row in manifest["required_tests"]] == [
        "test_other.py::test_same_name",
        "test_security.py::test_required_security_gate",
    ]


def test_missing_requirement_is_not_collected(pytester: Pytester) -> None:
    pytester.makepyfile(test_one="def test_one(): pass")
    result = pytester.runpytest(
        "--required-tests=test_one.py::test_missing",
        "--required-tests-manifest=coverage.json",
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    assert manifest["required_tests"][0]["stage"] == "not_collected"
    assert manifest["required_tests"][0]["matches"] == []


def test_required_plugin_can_be_disabled(pytester: Pytester) -> None:
    pytester.makepyfile(test_one="def test_one(): pass")
    result = pytester.runpytest("-p", "no:required_tests")
    assert result.ret == ExitCode.OK
    result.stdout.fnmatch_lines(["*1 passed*"])
    result.stdout.no_fnmatch_line("*required test coverage*")


def test_plugin_registered_in_stash(pytester: Pytester) -> None:
    pytester.makepyfile(test_one="def test_one(): pass")
    pytester.makeini(
        """
        [pytest]
        required_tests = test_one.py::test_one
        """
    )
    result = pytester.runpytest()
    assert result.ret == ExitCode.OK
    result.stdout.fnmatch_lines([
        "*required test coverage*",
        "[ran] test_one.py::test_one -> passed (call)",
    ])


def test_stopped_session_marks_not_run(pytester: Pytester) -> None:
    pytester.makepyfile(
        test_order="""
        def test_fails_first():
            assert False

        def test_late_required():
            pass
        """
    )
    result = pytester.runpytest(
        "--required-tests=test_order.py::test_late_required",
        "--required-tests-manifest=coverage.json",
        "-x",
    )
    assert result.ret == ExitCode.TESTS_FAILED
    manifest = _manifest(pytester)
    row = manifest["required_tests"][0]
    assert row["stage"] == "not_run"
    assert row["matches"][0]["outcome"] is None
    assert manifest["exit_status"] == int(ExitCode.TESTS_FAILED)


def test_skipped_required_test_still_ran(pytester: Pytester) -> None:
    pytester.makepyfile(
        test_skip="""
        import pytest

        @pytest.mark.skip(reason="unavailable")
        def test_skipped():
            pass
        """
    )
    result = pytester.runpytest(
        "--required-tests=test_skip.py::test_skipped",
        "--required-tests-manifest=coverage.json",
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    match = manifest["required_tests"][0]["matches"][0]
    assert match["stage"] == "ran"
    assert match["outcome"] == {"result": "skipped", "phase": "setup"}


def test_collection_error_is_reported(pytester: Pytester) -> None:
    pytester.makepyfile(test_good="def test_good(): pass")
    pytester.makefile(".py", test_broken="this is not valid python")
    result = pytester.runpytest(
        "--required-tests=test_good.py::test_good",
        "--required-tests-manifest=coverage.json",
    )
    assert result.ret == ExitCode.INTERRUPTED
    manifest = _manifest(pytester)
    assert manifest["exit_status"] == int(ExitCode.INTERRUPTED)
    assert any(
        error["nodeid"].endswith("test_broken.py")
        for error in manifest["collection_errors"]
    )


def test_manifest_written_next_to_launch_dir(pytester: Pytester) -> None:
    pytester.makepyfile(test_one="def test_one(): pass")
    result = pytester.runpytest(
        "--required-tests=test_one.py::test_one",
        "--required-tests-manifest=coverage.json",
    )
    assert result.ret == ExitCode.OK
    manifest_path = pytester.path.joinpath("coverage.json")
    assert manifest_path.is_file()


def test_missing_required_tests_file_is_usage_error(pytester: Pytester) -> None:
    pytester.makepyfile(test_one="def test_one(): pass")
    result = pytester.runpytest(
        "--required-tests-file=does-not-exist.txt",
        "--required-tests-manifest=coverage.json",
    )
    assert result.ret == ExitCode.USAGE_ERROR
    result.stderr.fnmatch_lines(["*file not found*"])


def test_at_file_reference(pytester: Pytester) -> None:
    pytester.makepyfile(test_one="def test_one(): pass")
    pytester.path.joinpath("gate.txt").write_text(
        "test_one.py::test_one\n", encoding="utf-8"
    )
    result = pytester.runpytest(
        "--required-tests=@gate.txt",
        "--required-tests-manifest=coverage.json",
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    assert manifest["required_tests"][0]["stage"] == "ran"


def test_wildcard_reports_earliest_match_stage(pytester: Pytester) -> None:
    pytester.makepyfile(
        test_param="""
        import pytest

        @pytest.mark.parametrize("value", [1, 2])
        def test_param(value):
            pass
        """
    )
    result = pytester.runpytest(
        "--required-tests=test_param.py::test_param[*]",
        "--required-tests-manifest=coverage.json",
        "--deselect=test_param.py::test_param[2]",
    )
    assert result.ret == ExitCode.OK
    manifest = _manifest(pytester)
    row = manifest["required_tests"][0]
    assert row["stage"] == "deselected"
    match_stages = {
        match["nodeid"]: match["stage"] for match in row["matches"]
    }
    assert match_stages == {
        "test_param.py::test_param[1]": "ran",
        "test_param.py::test_param[2]": "deselected",
    }


def test_collection_interruption_marks_not_run(pytester: Pytester) -> None:
    """A collected candidate is not "deselected" if selection never ran."""
    pytester.makepyfile(test_good="def test_good(): pass")
    pytester.makefile(".py", test_broken="this is not valid python")
    result = pytester.runpytest(
        "--required-tests=test_good.py::test_good",
        "--required-tests-manifest=coverage.json",
    )
    assert result.ret == ExitCode.INTERRUPTED
    manifest = _manifest(pytester)
    row = manifest["required_tests"][0]
    assert row["stage"] == "not_run"
    assert [match["nodeid"] for match in row["matches"]] == ["test_good.py::test_good"]
