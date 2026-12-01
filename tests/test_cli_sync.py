from __future__ import annotations

import json
import os
import subprocess
import sys
from unittest import mock

import pytest
from pip._vendor.packaging.version import Version

from piptools.scripts import sync


@pytest.fixture(autouse=True)
def _temp_default_reqs(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sync, "DEFAULT_REQUIREMENTS_FILE", str(tmp_path / "requirements.txt")
    )


def test_run_as_module_sync():
    """piptools can be run as ``python -m piptools ...``."""

    result = subprocess.run(
        [sys.executable, "-m", "piptools", "sync", "--help"],
        stdout=subprocess.PIPE,
        check=True,
    )

    # Should have run pip-sync successfully.
    assert result.stdout.startswith(b"Usage:")
    assert b"Synchronize virtual environment with" in result.stdout


def test_sync_help_opt_supports_short_and_long_flag(runner):
    shortflag_result = runner.pip_sync("-h")
    longflag_result = runner.pip_sync("--help")

    assert shortflag_result.stdout.startswith("Usage:")
    assert longflag_result.stdout.startswith("Usage:")
    assert shortflag_result.stdout == longflag_result.stdout


def test_sync_help_opt_shows_examples_section(runner):
    result = runner.pip_sync("-h")
    assert result.stdout.startswith("Usage:")

    # not only should there be an `Examples` section in the output, but it should have
    # no preceding whitespace where it is shown
    assert "\nExamples:\n" in result.stdout


@mock.patch("piptools.sync.run")
def test_quiet_option(run, runner, tmp_path_cwd):
    """sync command can be run with `--quiet` or `-q` flag."""
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("six==1.10.0")

    out = runner.pip_sync("-q")
    assert not out.stderr_bytes

    # for every call to pip ensure the `-q` flag is set
    assert run.call_count == 2
    for call in run.call_args_list:
        assert "-q" in call[0][0]


@mock.patch("piptools.sync.run")
def test_quiet_option_when_up_to_date(run, runner, tmp_path_cwd):
    """
    Sync should output nothing when everything is up to date and quiet option is set.
    """
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).touch()

    with mock.patch("piptools.sync.diff", return_value=(set(), set())):
        out = runner.pip_sync("-q")

    assert not out.stderr_bytes
    run.assert_not_called()


def test_no_requirements_file(runner):
    """
    It should raise an error if there are no input files
    and a requirements.txt file does not exist.
    """
    out = runner.pip_sync(expect_exit_code=2)

    assert "No requirement files given" in out.stderr


def test_input_files_with_dot_in_extension(runner, tmp_path):
    """
    It should raise an error if some of the input files have .in extension.
    """
    req_in = tmp_path / "requirements.in"
    req_in.write_text("six==1.10.0")

    out = runner.pip_sync([str(req_in)], expect_exit_code=2)

    assert "ERROR: Some input files have the .in extension" in out.stderr


def test_force_files_with_dot_in_extension(runner, tmp_path):
    """
    It should print a warning and sync anyway if some of the input files
    have .in extension.
    """
    req_in = tmp_path / "requirements.in"
    req_in.write_text("six==1.10.0")

    with mock.patch("piptools.sync.run"):
        out = runner.pip_sync([str(req_in), "--force"])

    assert "WARNING: Some input files have the .in extension" in out.stderr


@pytest.mark.parametrize(
    ("req_lines", "should_raise"),
    (
        (["six>1.10.0", "six<1.10.0"], True),
        (
            ["six>1.10.0 ; python_version>='3.0'", "six<1.10.0 ; python_version<'3.0'"],
            False,
        ),
    ),
)
def test_merge_error(req_lines, should_raise, runner, tmp_path_cwd):
    """
    Sync command should raise an error if there are merge errors.
    It should not raise an error if otherwise incompatible requirements
    are isolated by exclusive environment markers.
    """
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text(
        "\n".join(req_lines) + "\n"
    )

    with mock.patch("piptools.sync.run"):
        out = runner.pip_sync("-n", expect_exit_code=2 if should_raise else 1)

    if should_raise:
        assert "Incompatible requirements found" in out.stderr


@pytest.mark.parametrize(
    "req_line",
    (
        "file:.",
        "-e file:.",
    ),
)
@mock.patch("piptools.sync.run")
def test_merge_no_name_urls(run, req_line, runner, tmp_path):
    """
    Test sync succeeds when merging requirements that lack names.
    """
    reqs_paths = [
        (tmp_path / name) for name in ("requirements.txt", "dev_requirements.txt")
    ]

    for reqs_path in reqs_paths:
        reqs_path.write_text(f"{req_line} \n")

    runner.pip_sync([str(path) for path in reqs_paths])
    assert run.call_count == 2


@pytest.mark.parametrize(
    ("cli_flags", "expected_install_flags"),
    (
        (
            ["--find-links", "./libs1", "--find-links", "./libs2"],
            ["--find-links", "./libs1", "--find-links", "./libs2"],
        ),
        (["--no-index"], ["--no-index"]),
        (
            ["--index-url", "https://example.com"],
            ["--index-url", "https://example.com"],
        ),
        (
            ["--extra-index-url", "https://foo", "--extra-index-url", "https://bar"],
            ["--extra-index-url", "https://foo", "--extra-index-url", "https://bar"],
        ),
        (
            ["--trusted-host", "foo", "--trusted-host", "bar"],
            ["--trusted-host", "foo", "--trusted-host", "bar"],
        ),
        (["--user"], ["--user"]),
        (["--cert", "foo.crt"], ["--cert", "foo.crt"]),
        (["--client-cert", "foo.pem"], ["--client-cert", "foo.pem"]),
        (
            ["--pip-args", "--no-cache-dir --no-deps --no-warn-script-location"],
            ["--no-cache-dir", "--no-deps", "--no-warn-script-location"],
        ),
        (["--pip-args='--cache-dir=/tmp'"], ["--cache-dir=/tmp"]),
        (
            ["--pip-args=\"--cache-dir='/tmp/cache dir with spaces/'\""],
            ["--cache-dir='/tmp/cache dir with spaces/'"],
        ),
    ),
)
@mock.patch("piptools.sync.run")
def test_pip_install_flags(
    run, cli_flags, expected_install_flags, runner, tmp_path_cwd
):
    """
    Test the cli flags have to be passed to the pip install command.
    """
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("six==1.10.0")

    runner.pip_sync(cli_flags)

    call_args = [call[0][0] for call in run.call_args_list]
    called_install_options = [args[6:] for args in call_args if args[3] == "install"]
    assert called_install_options == [expected_install_flags], f"call_args: {call_args}"


@pytest.mark.parametrize(
    "install_flags",
    (
        ["--no-index"],
        ["--index-url", "https://example.com"],
        ["--extra-index-url", "https://example.com"],
        ["--find-links", "./libs1"],
        ["--trusted-host", "example.com"],
        ["--no-binary", ":all:"],
        ["--only-binary", ":all:"],
    ),
)
@mock.patch("piptools.sync.run")
def test_pip_install_flags_in_requirements_file(
    run, runner, tmp_path_cwd, install_flags
):
    """
    Test the options from requirements.txt file pass to the pip install command.
    """
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text(
        " ".join(install_flags) + "\nsix==1.10.0"
    )

    runner.pip_sync()

    # Make sure pip install command has expected options
    call_args = [call[0][0] for call in run.call_args_list]
    called_install_options = [args[6:] for args in call_args if args[3] == "install"]
    assert called_install_options == [install_flags], f"Called args: {call_args}"


@mock.patch("piptools.sync.run")
def test_sync_ask_declined(run, runner, tmp_path_cwd):
    """
    Make sure nothing is installed if the confirmation is declined
    """
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("small-fake-a==1.10.0")

    runner.pip_sync(["--ask"], input="n\n", expect_exit_code=1)

    run.assert_not_called()


@mock.patch("piptools.sync.run")
def test_sync_ask_accepted(run, runner, tmp_path_cwd):
    """
    Make sure pip is called when the confirmation is accepted (even if
    --dry-run is given)
    """
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("small-fake-a==1.10.0")

    runner.pip_sync("--ask --dry-run", input="y\n")

    assert run.call_count == 2


def test_sync_dry_run_returns_non_zero_exit_code(runner, tmp_path_cwd):
    """
    Make sure non-zero exit code is returned when --dry-run is given.
    """
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("small-fake-a==1.10.0")

    runner.pip_sync("--dry-run", expect_exit_code=1)


@mock.patch("piptools.sync.run")
def test_python_executable_option(run, runner, tmp_path_cwd, fake_dist):
    """
    Make sure sync command can run with `--python-executable` option.
    """
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("small-fake-a==1.10.0")

    custom_executable = os.path.abspath(sys.executable)

    runner.pip_sync(["--python-executable", custom_executable])

    assert run.call_count == 2

    call_args = [call[0][0] for call in run.call_args_list]
    called_uninstall_options = [
        args[:5] for args in call_args if args[3] == "uninstall"
    ]
    called_install_options = [args[:-1] for args in call_args if args[3] == "install"]

    assert called_uninstall_options == [
        [custom_executable, "-m", "pip", "uninstall", "-y"]
    ]
    assert called_install_options == [[custom_executable, "-m", "pip", "install", "-r"]]


@pytest.mark.parametrize(
    "python_executable",
    (
        "/tmp/invalid_executable",
        "invalid_python",
    ),
)
def test_invalid_python_executable(runner, tmp_path_cwd, python_executable):
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("small-fake-a==1.10.0")

    out = runner.pip_sync(
        ["--python-executable", python_executable], expect_exit_code=2
    )
    message = "Could not resolve '{}' as valid executable path or alias.\n"
    assert out.stderr == message.format(python_executable)


@mock.patch("piptools._internal._pip_api.get_pip_version_for_python_executable")
def test_invalid_pip_version_in_python_executable(
    get_pip_version_for_python_executable, runner, tmp_path_cwd
):
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("small-fake-a==1.10.0")

    # a dummy executable on Windows needs to end in `.exe` in order for
    # `shutil.which` to find it
    custom_executable = tmp_path_cwd / "custom_executable.exe"
    custom_executable.touch()
    custom_executable.chmod(0o700)

    get_pip_version_for_python_executable.return_value = Version("19.1")

    out = runner.pip_sync(
        ["--python-executable", str(custom_executable)], expect_exit_code=2
    )
    message = (
        "Target python executable '{}' has pip version 19.1 installed. "
        "Version"  # ">=20.3 is expected.\n" part is omitted
    )
    assert out.stderr.startswith(message.format(custom_executable))


@mock.patch("piptools.sync.run")
def test_default_python_executable_option(run, runner, tmp_path_cwd):
    """
    Make sure sys.executable is used when --python-executable is not provided.
    """
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("small-fake-a==1.10.0")

    runner.pip_sync()

    assert run.call_count == 2

    call_args = [call[0][0] for call in run.call_args_list]
    called_install_options = [args[:-1] for args in call_args if args[3] == "install"]
    assert called_install_options == [
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "-r",
        ]
    ]


@mock.patch("piptools.sync.run")
def test_default_config_option(run, runner, make_config_file, tmp_path_cwd):
    make_config_file("dry-run", True)
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("six==1.10.0")

    out = runner.pip_sync(expect_exit_code=1)

    assert "Would install:" in out.stdout


@mock.patch("piptools.sync.run")
def test_config_option(run, runner, tmp_path_cwd, make_config_file):
    config_file = make_config_file("dry-run", True)
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("six==1.10.0")

    out = runner.pip_sync(["--config", config_file.as_posix()], expect_exit_code=1)

    assert "Would install:" in out.stdout


@mock.patch("piptools.sync.run")
def test_no_config_option_overrides_config_with_defaults(
    run, runner, tmp_path_cwd, make_config_file
):
    config_file = make_config_file("dry-run", True)
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("six==1.10.0")

    out = runner.pip_sync(["--no-config", "--config", config_file.as_posix()])

    assert "Would install:" not in out.stdout


@mock.patch("piptools.sync.run")
def test_raise_error_on_unknown_config_option(
    run, runner, tmp_path_cwd, make_config_file
):
    config_file = make_config_file("unknown-option", True)
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("six==1.10.0")

    out = runner.pip_sync(["--config", config_file.as_posix()], expect_exit_code=2)

    assert "No such config key 'unknown_option'" in out.stderr


@mock.patch("piptools.sync.run")
def test_raise_error_on_invalid_config_option(
    run, runner, tmp_path_cwd, make_config_file
):
    config_file = make_config_file("dry-run", ["invalid", "value"])
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("six==1.10.0")

    out = runner.pip_sync(["--config", config_file.as_posix()], expect_exit_code=2)

    assert "Invalid value for config key 'dry_run': ['invalid', 'value']" in out.stderr


@mock.patch("piptools.sync.run")
def test_allow_in_config_pip_compile_option(
    run, runner, tmp_path_cwd, make_config_file
):
    config_file = make_config_file("generate-hashes", True)  # pip-compile's option
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("six==1.10.0")

    out = runner.pip_sync(["--verbose", "--config", config_file.as_posix()])

    assert "Using pip-tools configuration defaults found" in out.stderr


@mock.patch("piptools.sync.run")
def test_tool_specific_config_option(run, runner, tmp_path_cwd, make_config_file):
    config_file = make_config_file(
        "dry-run", True, section="pip-tools", subsection="sync"
    )
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("six==1.10.0")

    out = runner.pip_sync(["--config", config_file.as_posix()], expect_exit_code=1)

    assert "Would install:" in out.stdout


def _write_plan(path, *, requirements, installed, install, uninstall):
    from piptools.sync import Plan

    plan = Plan(
        python_executable=os.path.abspath(sys.executable),
        requirements=tuple(requirements),
        installed=tuple(installed),
        install=tuple(install),
        uninstall=tuple(uninstall),
    )
    plan.write(path)
    return plan


@mock.patch("piptools.sync.run")
def test_apply_plan_allows_unrelated_requirements_comment_change(
    run, runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\nclick==4.0\n")
    installed = [fake_dist("django==1.7")]
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=installed
    ):
        runner.pip_sync(["--plan", "approved.json"])

        requirements_file.write_text(
            "# unrelated comment\n\nClick==4.0\ndjango==1.8  # same pin\n"
        )
        runner.pip_sync(["--apply-plan", "approved.json"])

    call_args = [call[0][0] for call in run.call_args_list]
    assert any(args[3] == "install" for args in call_args)


@mock.patch("piptools.sync.run")
def test_apply_plan_blocks_same_name_distribution_replacement(
    run, runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    url = "example @ file:///approved.zip#sha1=approved"
    requirements_file.write_text(f"{url}\n")
    approved_dist = [fake_dist(url)]
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=approved_dist
    ):
        runner.pip_sync(["--plan", "approved.json"])

    replacement = [fake_dist("example @ file:///replacement.zip#sha1=replacement")]
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=replacement
    ):
        out = runner.pip_sync(["--apply-plan", "approved.json"], expect_exit_code=2)

    run.assert_not_called()
    assert "uninstall actions added" in out.stderr


@mock.patch("piptools.sync.run")
def test_apply_plan_reports_completed_action_after_install_failure(
    run, runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\n")
    installed = [fake_dist("obsolete==1.0")]
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=installed
    ):
        runner.pip_sync(["--plan", "approved.json"])

    def fail_on_install(command, check):
        if command[3] == "install":
            raise subprocess.CalledProcessError(1, command)

    run.side_effect = fail_on_install
    with mock.patch.object(
        sync,
        "_get_installed_distributions",
        return_value=installed,
    ):
        out = runner.pip_sync(["--apply-plan", "approved.json"], expect_exit_code=1)

    assert run.call_count == 2
    assert run.call_args_list[0][0][0][3] == "uninstall"
    assert run.call_args_list[1][0][0][3] == "install"
    assert "completed: uninstall obsolete" in out.stderr
    assert "failed: install from" in out.stderr


@mock.patch("piptools.sync.run")
def test_apply_plan_blocks_when_only_uninstall_changes(
    run, runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\n")
    approved_installed = [fake_dist("django==1.7")]
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=approved_installed
    ):
        runner.pip_sync(["--plan", "approved.json"])

    current_installed = [
        fake_dist("django==1.7"),
        fake_dist("unexpected==1.0"),
    ]
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=current_installed
    ):
        out = runner.pip_sync(["--apply-plan", "approved.json"], expect_exit_code=2)

    run.assert_not_called()
    assert "uninstall actions added" in out.stderr
    assert "unexpected" in out.stderr


@mock.patch("piptools.sync.run")
def test_apply_plan_blocks_when_python_executable_changes(
    run, runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\n")
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=[fake_dist("django==1.7")]
    ):
        runner.pip_sync(["--plan", "approved.json"])

    with (
        mock.patch.object(sync, "_validate_python_executable", lambda _: None),
        mock.patch.object(
            sync,
            "get_sys_path_for_python_executable",
            lambda executable: [executable],
        ),
        mock.patch.object(
            sync,
            "_get_installed_distributions",
            return_value=[fake_dist("django==1.7")],
        ),
    ):
        out = runner.pip_sync(
            [
                "--apply-plan",
                "approved.json",
                "--python-executable",
                "/target/python3.10",
            ],
            expect_exit_code=2,
        )

    run.assert_not_called()
    assert "approved plan targets interpreter" in out.stderr


def test_apply_plan_reports_actions_after_real_failing_install(
    runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("nonexistent-package==1.0\n")
    installed = [fake_dist("obsolete==1.0")]

    # Use a tiny Python shim as the target interpreter: the first pip call
    # succeeds, the second one fails, just like a real pip install failure.
    shim_dir = tmp_path_cwd / "shim"
    shim_dir.mkdir()
    shim = shim_dir / "python"
    log = tmp_path_cwd / "calls.log"
    shim.write_text(
        "#!/bin/sh\n"
        'echo "$@" >> {log}\n'
        'case "$3" in\n'
        "  uninstall) exit 0 ;;\n"
        "  install) exit 1 ;;\n"
        "esac\n"
        "exit 0\n".format(log=log)
    )
    shim.chmod(0o755)

    with (
        mock.patch.object(sync, "_validate_python_executable", lambda _: None),
        mock.patch.object(
            sync,
            "get_sys_path_for_python_executable",
            lambda executable: [executable],
        ),
        mock.patch.object(sync, "_get_installed_distributions", return_value=installed),
        mock.patch("piptools.sync.run") as run,
    ):
        runner.pip_sync(
            ["--plan", "approved.json", "--python-executable", str(shim)],
            expect_exit_code=0,
        )
        run.assert_not_called()

    with (
        mock.patch.object(sync, "_validate_python_executable", lambda _: None),
        mock.patch.object(
            sync,
            "get_sys_path_for_python_executable",
            lambda executable: [executable],
        ),
        mock.patch.object(sync, "_get_installed_distributions", return_value=installed),
    ):
        out = runner.pip_sync(
            [
                "--apply-plan",
                "approved.json",
                "--python-executable",
                str(shim),
            ],
            expect_exit_code=1,
        )

    calls = log.read_text().splitlines()
    assert len(calls) == 2
    assert "uninstall" in calls[0]
    assert "install" in calls[1]
    assert "completed: uninstall obsolete" in out.stderr
    assert "failed: install from" in out.stderr


def test_plan_apply_timing_scenarios(runner, tmp_path_cwd, fake_dist):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("stable==1.0\nobsolete==1.0\n")
    approved_installed = [fake_dist("obsolete==1.0")]

    with (
        mock.patch.object(
            sync, "_get_installed_distributions", return_value=approved_installed
        ),
        mock.patch("piptools.sync.run") as run,
    ):
        runner.pip_sync(["--plan", "approved.json"])
        run.assert_not_called()

        # Unrelated display changes (comments, ordering, casing) do not
        # invalidate the approved plan.
        requirements_file.write_text(
            "# regenerated\nobsolete==1.0  # same pin\nStable==1.0\n"
        )
        runner.pip_sync(["--apply-plan", "approved.json"])
        assert run.call_count == 1
        assert run.call_args[0][0][3] == "install"

        # A same-name replacement changes the installed distribution and
        # introduces an uninstall which was not in the approved plan.  Even
        # though the install set is unchanged, no command may be issued.
        run.reset_mock()
        replacement_installed = [
            fake_dist("stable @ file:///replacement.zip#sha1=replacement"),
            fake_dist("obsolete==1.0"),
        ]
        with mock.patch.object(
            sync,
            "_get_installed_distributions",
            return_value=replacement_installed,
        ):
            blocked = runner.pip_sync(
                ["--apply-plan", "approved.json"], expect_exit_code=2
            )
        run.assert_not_called()
        assert "uninstall actions added" in blocked.stderr


def test_ask_without_plan_keeps_existing_interactive_flow(
    runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\n")
    with (
        mock.patch.object(
            sync,
            "_get_installed_distributions",
            return_value=[fake_dist("django==1.7")],
        ),
        mock.patch("piptools.sync.run") as run,
    ):
        out = runner.pip_sync(["--ask"], input="y\n", expect_exit_code=0)

    assert run.call_count == 1
    assert "Would install:" in out.stdout
    assert "Would you like to proceed" in out.stdout


def test_ask_with_mismatched_plan_stops_before_prompt(runner, tmp_path_cwd, fake_dist):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\n")
    with (
        mock.patch.object(
            sync,
            "_get_installed_distributions",
            return_value=[fake_dist("django==1.7")],
        ),
        mock.patch("piptools.sync.run") as run,
    ):
        runner.pip_sync(["--plan", "approved.json"], expect_exit_code=0)
        run.assert_not_called()

    with mock.patch.object(
        sync,
        "_get_installed_distributions",
        return_value=[fake_dist("django==1.7"), fake_dist("intruder==1.0")],
    ):
        out = runner.pip_sync(
            ["--apply-plan", "approved.json", "--ask"],
            input="y\n",
            expect_exit_code=2,
        )

    run.assert_not_called()
    assert "Would you like to proceed" not in out.stdout
    assert "no longer matches" in out.stderr


def test_apply_plan_rejects_malformed_plan(runner, tmp_path_cwd):
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("django==1.8\n")
    (tmp_path_cwd / "bad.json").write_text("not json")

    out = runner.pip_sync(["--apply-plan", "bad.json"], expect_exit_code=2)
    assert "Invalid pip-sync plan" in out.stderr


def test_apply_plan_requires_existing_file(runner, tmp_path_cwd):
    (tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE).write_text("django==1.8\n")
    runner.pip_sync(["--apply-plan", "missing.json"], expect_exit_code=2)


def test_apply_plan_uses_approved_interpreter_by_default(
    runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\n")

    class TargetDist:
        key = "django"
        version = "1.7"
        requires: list = []
        direct_url = None

    with (
        mock.patch.object(sync, "_validate_python_executable", lambda _: None),
        mock.patch.object(
            sync,
            "get_sys_path_for_python_executable",
            lambda executable: [executable],
        ),
        mock.patch.object(
            sync, "_get_installed_distributions", return_value=[TargetDist()]
        ),
        mock.patch("piptools.sync.run") as run,
    ):
        runner.pip_sync(
            ["--plan", "approved.json", "--python-executable", "/target/python3.12"],
            expect_exit_code=0,
        )

        runner.pip_sync(["--apply-plan", "approved.json"], expect_exit_code=0)

    call_args = [call[0][0] for call in run.call_args_list]
    assert call_args[0][0] == "/target/python3.12"


@mock.patch("piptools.sync.run")
def test_plan_receipt_lists_actions_after_success(run, runner, tmp_path_cwd, fake_dist):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\n")
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=[fake_dist("flask==1.0")]
    ):
        runner.pip_sync(["--plan", "approved.json"], expect_exit_code=0)
        runner.pip_sync(
            ["--apply-plan", "approved.json", "--plan-receipt", "receipt.json"]
        )

    receipt = json.loads((tmp_path_cwd / "receipt.json").read_text())
    assert receipt["plan_matched"]
    assert receipt["failed"] is None
    assert any("uninstall flask" in action for action in receipt["issued"])
    assert any("install django==1.8" in action for action in receipt["issued"])
    assert receipt["not_performed"] == []


@mock.patch("piptools.sync.run")
def test_plan_receipt_records_failure_and_unperformed(
    run, runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\n")
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=[fake_dist("flask==1.0")]
    ):
        runner.pip_sync(["--plan", "approved.json"], expect_exit_code=0)

    def fail_on_install(command, check):
        if command[3] == "install":
            raise subprocess.CalledProcessError(1, command)

    run.side_effect = fail_on_install
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=[fake_dist("flask==1.0")]
    ):
        runner.pip_sync(
            ["--apply-plan", "approved.json", "--plan-receipt", "receipt.json"],
            expect_exit_code=1,
        )

    receipt = json.loads((tmp_path_cwd / "receipt.json").read_text())
    assert receipt["plan_matched"]
    assert receipt["failed"] is not None
    assert receipt["issued"] == ["uninstall flask"]
    assert "install django==1.8" in receipt["not_performed"]


@mock.patch("piptools.sync.run")
def test_apply_plan_blocks_semantic_requirements_change(
    run, runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\n")
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=[fake_dist("django==1.7")]
    ):
        runner.pip_sync(["--plan", "approved.json"], expect_exit_code=0)

        requirements_file.write_text("django==1.9\n")
        out = runner.pip_sync(["--apply-plan", "approved.json"], expect_exit_code=2)

    run.assert_not_called()
    assert "input requirements" in out.stderr
    assert "django==1.9" in out.stderr


@mock.patch("piptools.sync.run")
def test_plan_writes_artifact_without_running_pip(run, runner, tmp_path_cwd, fake_dist):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\n")
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=[fake_dist("flask==1.0")]
    ):
        out = runner.pip_sync(["--plan", "plan.json"], expect_exit_code=0)

    run.assert_not_called()
    assert "Wrote sync plan to" in out.stderr
    plan = json.loads((tmp_path_cwd / "plan.json").read_text())
    assert plan["install"] == ["django==1.8"]
    assert plan["uninstall"] == ["flask"]
    assert plan["installed"]


@mock.patch("piptools.sync.run")
def test_apply_plan_keeps_approved_actions_after_display_changes(
    run, runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\nclick==4.0\n")
    installed = [fake_dist("flask==1.0")]
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=installed
    ):
        runner.pip_sync(["--plan", "approved.json"], expect_exit_code=0)

        requirements_file.write_text("# comment\nclick==4.0\nDjango==1.8\n")
        runner.pip_sync(["--apply-plan", "approved.json"], expect_exit_code=0)

    call_args = [call[0][0] for call in run.call_args_list]
    assert call_args[0][3] == "uninstall"
    assert "flask" in call_args[0]
    assert call_args[1][3] == "install"
    assert "-r" in call_args[1]


@mock.patch("piptools.sync.run")
def test_apply_plan_works_without_requirements_file(
    run, runner, tmp_path_cwd, fake_dist
):
    requirements_file = tmp_path_cwd / sync.DEFAULT_REQUIREMENTS_FILE
    requirements_file.write_text("django==1.8\n")
    with mock.patch.object(
        sync, "_get_installed_distributions", return_value=[fake_dist("flask==1.0")]
    ):
        runner.pip_sync(["--plan", "approved.json"], expect_exit_code=0)
        requirements_file.unlink()
        runner.pip_sync(["--apply-plan", "approved.json"], expect_exit_code=0)

    call_args = [call[0][0] for call in run.call_args_list]
    assert call_args[0][3] == "uninstall"
    assert "flask" in call_args[0]
    assert call_args[1][3] == "install"
