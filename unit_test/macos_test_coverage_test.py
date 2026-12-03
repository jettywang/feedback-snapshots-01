"""Local regression tests for build/test coverage bookkeeping on macOS.

These tests drive the *real* ``macos.build`` orchestration loop, but replace
every side-effecting boundary (Python install, virtualenv, subprocess, audit)
with local build/test doubles.  That lets us prove, on a developer machine,
which wheels have actually been through the currently-approved test checks:

* a wheel that is genuinely tested in the matching arch sub-environment,
* a wheel whose test is actively skipped via ``CIBW_TEST_SKIP``,
* a configuration that is not part of the approved build selection at all,
* plus the shared-artifact case, where one abi3/universal2 wheel is built once
  and reused by a second ABI/identifier, and a plain standalone build as a
  control.

The doubles record both the *artifact receipt* (which wheel path was installed
and tested) and the *sub-environment* (which architecture prefix was used), so
a test can only claim "covered" when both line up with its own build
identifier.
"""

from __future__ import annotations

import dataclasses
import platform as platform_module
import textwrap
from pathlib import Path
from typing import Any

import pytest

import cibuildwheel.platforms.macos as macos
from cibuildwheel.environment import ParsedEnvironment
from cibuildwheel.frontend import BuildFrontendName
from cibuildwheel.options import BuildOptions, CommandLineArguments, Options

WHEEL_VERSION = "0.1.0"
WHEEL_DIST = "spam"


@dataclasses.dataclass
class BuildEvent:
    """A recorded build or test interaction with the local doubles."""

    kind: str
    identifier: str
    wheel: str | None = None
    arch: str | None = None
    cmd: str = ""


@dataclasses.dataclass
class FakeRunner:
    """Replaces the shell/call/venv/audit boundaries and records evidence."""

    events: list[BuildEvent] = dataclasses.field(default_factory=list)
    machine_arch: str = "arm64"
    current_identifier: str = ""

    # -- build side of the doubles ---------------------------------------

    def fake_setup_python(
        self,
        tmp: Path,
        python_configuration: macos.PythonConfiguration,
        dependency_constraint: Path | None,  # noqa: ARG002
        environment: ParsedEnvironment,
        build_frontend: BuildFrontendName,  # noqa: ARG002
    ) -> tuple[Path, str, dict[str, str]]:
        self.current_identifier = python_configuration.identifier
        base_python = tmp / "fake-base-python"
        base_python.mkdir(parents=True, exist_ok=True)
        (base_python / "python").touch()
        env = environment.as_dictionary(prev_environment={})
        return base_python, str(base_python / "python"), env

    def fake_call(self, *args: Any, **kwargs: Any) -> str | None:
        command = [str(arg) for arg in args]
        joined = " ".join(command)

        # the build frontend's wheel-producing call ("pip wheel" or "python -m build")
        out_flag = next(
            (
                arg
                for arg in command
                if str(arg).startswith(("--wheel-dir=", "--outdir=", "--out-dir="))
            ),
            None,
        )
        if out_flag is not None and ("wheel" in command or "build" in command):
            wheel_dir = Path(str(out_flag).split("=", 1)[1])
            wheel_dir.mkdir(parents=True, exist_ok=True)
            wheel_name = self._build_wheel_name()
            (wheel_dir / wheel_name).touch()
            self.events.append(
                BuildEvent(
                    kind="build",
                    identifier=self.current_identifier,
                    wheel=wheel_name,
                    cmd=joined,
                )
            )
            return "" if kwargs.get("capture_stdout") else None

        # test-time installs prove which wheel artifact reached the sub-env
        if "install" in command:
            wheel_arg = next(arg for arg in command if str(arg).endswith(".whl"))
            self.events.append(
                BuildEvent(
                    kind="install",
                    identifier=self.current_identifier,
                    wheel=Path(wheel_arg).name,
                    arch=self._arch_from_command(command),
                    cmd=joined,
                )
            )
            return None

        # the approved test command runs through the arch-aware shell wrapper,
        # i.e. call([arch -x86_64], /bin/sh -c <cmd>), carrying the wheel receipt
        # and the arch-specific test cwd
        if "/bin/sh" in command and "-c" in command and "pytest" in joined:
            test_command = command[command.index("-c") + 1]
            self.events.append(
                BuildEvent(
                    kind="test",
                    identifier=self.current_identifier,
                    wheel=self._receipt_wheel(test_command),
                    arch=self._arch_from_command(command),
                    cmd=test_command,
                )
            )
            return None

        if kwargs.get("capture_stdout"):
            return ""
        return None

    def fake_shell(
        self,
        *commands: str,
        env: dict[str, str] | None = None,  # noqa: ARG002
        cwd: Path | str | None = None,  # noqa: ARG002
    ) -> None:
        command = " ".join(commands)

        # delocate repair: copy the freshly built wheel into the repaired dir
        if command.startswith("delocate-wheel"):
            source = Path(next(token for token in command.split() if token.endswith(".whl")))
            dest_dir = self._dest_dir_from_repair(command)
            dest_dir.mkdir(parents=True, exist_ok=True)
            (dest_dir / source.name).touch()

    # -- helpers ----------------------------------------------------------

    def _build_wheel_name(self) -> str:
        identifier = self.current_identifier
        interpreter, platform = identifier.split("-", 1)
        if platform == "macosx_universal2":
            # abi3 stable-ABI wheel: buildable once and reusable by later CPython ABIs
            return f"{WHEEL_DIST}-{WHEEL_VERSION}-cp310-abi3-macosx_10_9_universal2.whl"
        if platform == "macosx_arm64":
            return f"{WHEEL_DIST}-{WHEEL_VERSION}-{interpreter}-{interpreter}-macosx_11_0_arm64.whl"
        return f"{WHEEL_DIST}-{WHEEL_VERSION}-{interpreter}-{interpreter}-macosx_10_9_x86_64.whl"

    @staticmethod
    def _dest_dir_from_repair(command: str) -> Path:
        tokens = command.split()
        return Path(tokens[tokens.index("-w") + 1])

    def _arch_from_command(self, command: list[str]) -> str:
        # Rosetta-emulated slices are prefixed with `arch -x86_64`;
        # every other slice runs on the native machine architecture.
        if command[:2] == ["arch", "-x86_64"]:
            return "x86_64"
        return self.machine_arch

    @staticmethod
    def _receipt_wheel(command: str) -> str | None:
        for token in command.split():
            if token.endswith(".whl"):
                return Path(token).name
        return None


@pytest.fixture
def fake_runner(monkeypatch: pytest.MonkeyPatch) -> FakeRunner:
    runner = FakeRunner()

    monkeypatch.setattr(macos, "setup_python", runner.fake_setup_python)
    monkeypatch.setattr(macos, "call", runner.fake_call)
    monkeypatch.setattr(macos, "shell", runner.fake_shell)
    monkeypatch.setattr(macos, "virtualenv", _fake_virtualenv)
    monkeypatch.setattr(macos, "run_audit", _fake_run_audit)
    monkeypatch.setattr(macos, "find_uv", lambda: None)
    monkeypatch.setattr(macos, "get_pip_version", lambda _env: "24.0")
    monkeypatch.setattr(platform_module, "machine", lambda: runner.machine_arch)

    return runner


def _fake_virtualenv(
    version: str,  # noqa: ARG001
    python: Path,  # noqa: ARG001
    venv_path: Path,  # noqa: ARG001
    dependency_constraint: Path | None,  # noqa: ARG001
    *,
    use_uv: bool,  # noqa: ARG001
    env: dict[str, str] | None = None,
    pip_version: str | None = None,  # noqa: ARG001
    marker_env: dict[str, str] | None = None,  # noqa: ARG001
) -> dict[str, str]:
    return dict(env or {})


def _fake_run_audit(
    *,
    tmp_dir: Path,  # noqa: ARG001
    build_options: BuildOptions,  # noqa: ARG001
    wheel: Path,  # noqa: ARG001
) -> None:
    return None


def _make_options(tmp_path: Path, config: str) -> Options:
    package_dir = tmp_path / "project"
    package_dir.mkdir(exist_ok=True)
    (package_dir / "pyproject.toml").write_text(textwrap.dedent(config))

    args = CommandLineArguments.defaults()
    args.package_dir = package_dir
    args.platform = "macos"
    args.output_dir = tmp_path / "wheelhouse"

    return Options(platform="macos", command_line_arguments=args, env={})


def _events_of(events: list[BuildEvent], kind: str) -> list[BuildEvent]:
    return [event for event in events if event.kind == kind]


def _archs_of(events: list[BuildEvent]) -> list[str]:
    return sorted(event.arch for event in events if event.arch is not None)


def _run_build(options: Options, tmp_path: Path, name: str = "run") -> None:
    run_dir = tmp_path / name
    run_dir.mkdir(parents=True, exist_ok=True)
    macos.build(options, run_dir)


def test_universal2_wheel_fully_covered_on_both_archs(
    fake_runner: FakeRunner, tmp_path: Path
) -> None:
    """A selected universal2 wheel is tested once per arch in its own sub-env."""
    fake_runner.machine_arch = "arm64"
    config = """
        [tool.cibuildwheel]
        build = "cp311-macosx_universal2"
        archs = "universal2"
        test-command = "pytest {wheel}"
    """
    options = _make_options(tmp_path, config)

    _run_build(options, tmp_path)

    tests = _events_of(fake_runner.events, "test")
    installs = _events_of(fake_runner.events, "install")

    # one receipt per architecture, both pointing at the same physical wheel
    assert _archs_of(tests) == ["arm64", "x86_64"]
    assert {event.wheel for event in tests} == {"spam-0.1.0-cp310-abi3-macosx_10_9_universal2.whl"}
    # the install receipts must use the matching arch-prefixed sub-environment
    assert _archs_of(installs) == ["arm64", "x86_64"]
    assert all(
        event.wheel == "spam-0.1.0-cp310-abi3-macosx_10_9_universal2.whl" for event in installs
    )
    # the single shared wheel is the only artifact shipped to the wheelhouse
    assert sorted(p.name for p in options.globals.output_dir.glob("*.whl")) == [
        "spam-0.1.0-cp310-abi3-macosx_10_9_universal2.whl"
    ]


def test_test_skip_leaves_wheel_built_but_not_covered(
    fake_runner: FakeRunner, tmp_path: Path
) -> None:
    """An active CIBW_TEST_SKIP ships the wheel but produces no test receipt."""
    fake_runner.machine_arch = "arm64"
    config = """
        [tool.cibuildwheel]
        build = "cp311-macosx_universal2"
        archs = "universal2"
        test-skip = "*_universal2:arm64"
        test-command = "pytest {wheel}"
    """
    options = _make_options(tmp_path, config)

    _run_build(options, tmp_path)

    tests = _events_of(fake_runner.events, "test")
    installs = _events_of(fake_runner.events, "install")

    # arm64 was actively skipped; only the x86_64 slice has coverage evidence
    assert [event.arch for event in tests] == ["x86_64"]
    assert [event.arch for event in installs] == ["x86_64"]
    assert tests[0].wheel == "spam-0.1.0-cp310-abi3-macosx_10_9_universal2.whl"
    # the wheel is still published even though one slice was never tested
    assert sorted(p.name for p in options.globals.output_dir.glob("*.whl")) == [
        "spam-0.1.0-cp310-abi3-macosx_10_9_universal2.whl"
    ]


def test_unselected_architecture_has_no_evidence(fake_runner: FakeRunner, tmp_path: Path) -> None:
    """An architecture outside the approved build selection leaves no trace."""
    fake_runner.machine_arch = "arm64"
    config = """
        [tool.cibuildwheel]
        build = "cp311-macosx_arm64"
        archs = "arm64"
        test-command = "pytest {wheel}"
    """
    options = _make_options(tmp_path, config)

    _run_build(options, tmp_path)

    tests = _events_of(fake_runner.events, "test")
    installs = _events_of(fake_runner.events, "install")

    # only the single selected arm64 build exists; x86_64 was never approved
    assert [event.arch for event in tests] == ["arm64"]
    assert [event.identifier for event in tests] == ["cp311-macosx_arm64"]
    assert all("x86_64" not in (event.wheel or "") for event in tests)
    assert sorted(p.name for p in options.globals.output_dir.glob("*.whl")) == [
        "spam-0.1.0-cp311-cp311-macosx_11_0_arm64.whl"
    ]
    # sanity: an install receipt exists for the one covered identifier only
    assert {event.identifier for event in installs} == {"cp311-macosx_arm64"}


def test_shared_abi3_wheel_reused_but_only_first_identifier_tested(
    fake_runner: FakeRunner, tmp_path: Path
) -> None:
    """The reused wheel is tested again per identifier; build happens just once."""
    fake_runner.machine_arch = "arm64"
    config = """
        [tool.cibuildwheel]
        build = "cp311-macosx_universal2 cp312-macosx_universal2"
        archs = "universal2"
        test-skip = "cp312-*"
        test-command = "pytest {wheel}"
    """
    options = _make_options(tmp_path, config)

    _run_build(options, tmp_path)

    tests = _events_of(fake_runner.events, "test")
    builds = _events_of(fake_runner.events, "build")

    # cp312 reuses the cp310-abi3 wheel and is test-skipped, so only cp311 is covered
    assert {event.identifier for event in tests} == {"cp311-macosx_universal2"}
    assert _archs_of(tests) == ["arm64", "x86_64"]
    # the wheel was physically produced once and shared, never rebuilt
    assert len(builds) == 1
    assert sorted(p.name for p in options.globals.output_dir.glob("*.whl")) == [
        "spam-0.1.0-cp310-abi3-macosx_10_9_universal2.whl"
    ]


def test_replan_after_changing_test_skip_restores_full_coverage(
    fake_runner: FakeRunner, tmp_path: Path
) -> None:
    """Re-running with the skip removed must produce the missing arm64 evidence."""
    fake_runner.machine_arch = "arm64"
    base_config = """
        [tool.cibuildwheel]
        build = "cp311-macosx_universal2"
        archs = "universal2"
        __SKIP_LINE__
        test-command = "pytest {wheel}"
    """

    skipped = base_config.replace("__SKIP_LINE__", 'test-skip = "*_universal2:arm64"')
    _run_build(_make_options(tmp_path, skipped), tmp_path, "run-1")

    first = _events_of(fake_runner.events, "test")
    assert _archs_of(first) == ["x86_64"]

    fake_runner.events.clear()
    full = base_config.replace("__SKIP_LINE__", "")
    _run_build(_make_options(tmp_path, full), tmp_path, "run-2")

    second = _events_of(fake_runner.events, "test")
    assert _archs_of(second) == ["arm64", "x86_64"]
    assert {event.wheel for event in second} == {"spam-0.1.0-cp310-abi3-macosx_10_9_universal2.whl"}


def test_standalone_single_arch_build_control(fake_runner: FakeRunner, tmp_path: Path) -> None:
    """A normal non-reused x86_64 build has exactly one matching test receipt."""
    fake_runner.machine_arch = "x86_64"
    config = """
        [tool.cibuildwheel]
        build = "cp311-macosx_x86_64"
        archs = "x86_64"
        test-command = "pytest {wheel}"
    """
    options = _make_options(tmp_path, config)

    _run_build(options, tmp_path)

    tests = _events_of(fake_runner.events, "test")
    installs = _events_of(fake_runner.events, "install")

    assert len(tests) == 1
    assert tests[0].arch == "x86_64"
    assert tests[0].identifier == "cp311-macosx_x86_64"
    assert tests[0].wheel == "spam-0.1.0-cp311-cp311-macosx_10_9_x86_64.whl"
    assert len(installs) == 1
    assert installs[0].wheel == tests[0].wheel
    assert sorted(p.name for p in options.globals.output_dir.glob("*.whl")) == [
        "spam-0.1.0-cp311-cp311-macosx_10_9_x86_64.whl"
    ]
