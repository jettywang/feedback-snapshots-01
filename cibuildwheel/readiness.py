"""Offline readiness check for cibuildwheel's wheel-test integration.

The real platform flows (see ``cibuildwheel/platforms/macos.py`` around the
``Testing wheel...`` step, and the matching linux/windows code) perform three
non-atomic phases per approved target:

1. create a dedicated test virtual environment with
   :func:`cibuildwheel.venv.virtualenv`;
2. install the wheel under test (with ``test_extras``) and then the confirmed
   ``test_requires`` dependency input into that environment;
3. copy ``test_sources`` into a temporary test cwd and enter
   ``test_command`` there with the activated environment.

A directory containing a virtual environment only proves phase 1 happened.
This module implements a readiness check that binds the *actually observed
interpreter*, the *exact test dependency input* (including hashes of local
``-r`` files) and the *wheel under verification* into one hash-chained evidence
record per target. A rehearsal can run fully offline with recording doubles
for the three process boundaries, including a scripted abort at the second
target's dependency installation and a stale legacy test directory used as a
control.

The module is deliberately framework-agnostic about where targets come from:
:class:`ReadinessPlan` is built from the resolved :class:`cibuildwheel.options.BuildOptions`
for a cibuildwheel identifier plus the release machine's own approval manifest.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import platform as platform_module
import shutil
import subprocess
import sys
import zipfile
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Self, cast

from cibuildwheel.options import BuildOptions, CommandLineArguments, Options
from cibuildwheel.util.file import copy_test_sources
from cibuildwheel.util.helpers import prepare_command
from cibuildwheel.venv import activate_virtualenv

READINESS_SCHEMA = "cibuildwheel-readiness/v1"
BASIS_SCHEMA = "cibuildwheel-readiness-run-basis/v1"
RECEIPT_SCHEMA = "cibuildwheel-readiness-test-receipt/v1"
APPROVALS_SCHEMA = "cibuildwheel-readiness-approvals/v1"

# Stage identifiers mirror the three recorded boundaries of the real flow.
STAGE_ENV_CREATE = "environment-create"
STAGE_INSTALL = "dependency-install"
STAGE_TEST_ENTRY = "test-command"
STAGE_RESUME = "resume"

INVOCATION_WHEEL = "wheel"
INVOCATION_TEST_REQUIRES = "test-requires"

OUTCOME_SUCCEEDED = "succeeded"
OUTCOME_ABORTED = "aborted"
OUTCOME_FAILED = "failed"

STATUS_PENDING = "pending"
STATUS_ENV_CREATED = "environment-created"
STATUS_QUALIFIED = "ready-for-security-test"
STATUS_INSTALL_FAILED = "install-failed"
STATUS_TEST_FAILED = "test-failed"
STATUS_RESTART_REQUIRED = "restart-required"

CLASSIFICATION_APPROVED = "approved-test-source"
CLASSIFICATION_LEGACY_STALE = "legacy-stale"
CLASSIFICATION_UNRELATED = "unrelated-test-dir"

WHEEL_DISTRIBUTION = "security_demo"
WHEEL_VERSION = "1.4.2"
DEMO_WHEEL_NAME = f"{WHEEL_DISTRIBUTION}-{WHEEL_VERSION}-py3-none-any.whl"

FaultPolicy = Callable[[str, str, str, int], bool]
Clock = Callable[[], str]


class ReadinessError(Exception):
    """Base class for readiness-check failures."""


class StageAborted(ReadinessError):
    """Raised by a recording double when a rehearsed stage is aborted."""

    def __init__(
        self,
        target_id: str,
        stage: str,
        invocation: str | None,
        record_seq: int,
        argv: Sequence[str],
    ) -> None:
        super().__init__(f"{target_id}: {stage} ({invocation}) aborted at record #{record_seq}")
        self.target_id = target_id
        self.stage = stage
        self.invocation = invocation
        self.record_seq = record_seq
        self.argv = list(argv)


class TestCommandFailed(ReadinessError):
    """The recorded test command entered but exited non-zero."""

    def __init__(self, target_id: str, returncode: int, record_seq: int) -> None:
        super().__init__(f"{target_id}: test command exited {returncode} at record #{record_seq}")
        self.target_id = target_id
        self.returncode = returncode
        self.record_seq = record_seq


class DependencyInputDrift(ReadinessError):
    """The dependency input changed between planning and execution."""


class ResumeRestartRequired(ReadinessError):
    """A resume cannot reuse the recorded input; restart from environment creation."""

    def __init__(self, target_id: str, reasons: Sequence[str]) -> None:
        super().__init__(f"{target_id}: restart required: {'; '.join(reasons)}")
        self.target_id = target_id
        self.reasons = list(reasons)


def utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(value: object) -> str:
    """Deterministic JSON encoding used for fingerprints and record hashes."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fingerprint(value: object) -> str:
    return sha256_bytes(canonical_json(value).encode("utf-8"))


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def read_json(path: Path) -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(path.read_text(encoding="utf-8")))


def default_fixture_dir() -> Path:
    """The committed release-machine fixture tree shipped next to this module."""
    return Path(__file__).resolve().parents[1] / "readiness" / "fixtures" / "release-machine"


def arch_prefix_for_identifier(identifier: str, host_machine: str) -> tuple[str, ...]:
    """Mirror the arch-prefix decision in ``platforms/macos.py``.

    An ``x86_64`` target on an arm64 host is driven through Rosetta via
    ``arch -x86_64`` in the real flow; the drill records the same prefix.
    """
    if identifier.endswith("x86_64") and host_machine == "arm64":
        return ("arch", "-x86_64")
    return ()


@dataclasses.dataclass(frozen=True, slots=True)
class InterpreterIdentity:
    executable: str
    version: str
    implementation: str
    platform_machine: str
    observed_by: str

    def to_dict(self) -> dict[str, str]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        return cls(
            executable=str(data["executable"]),
            version=str(data["version"]),
            implementation=str(data["implementation"]),
            platform_machine=str(data["platform_machine"]),
            observed_by=str(data["observed_by"]),
        )


def probe_interpreter(python_path: Path) -> InterpreterIdentity:
    """Observe the real interpreter behind a (possibly symlinked) venv python."""
    probe_code = (
        "import json, platform, sys; "
        "print(json.dumps({'executable': sys.executable, 'version': platform.python_version(), "
        "'implementation': platform.python_implementation(), 'machine': platform.machine()}))"
    )
    try:
        result = subprocess.run(
            [str(python_path), "-c", probe_code],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if result.returncode == 0 and result.stdout.strip():
            info = json.loads(result.stdout.strip().splitlines()[-1])
            return InterpreterIdentity(
                executable=str(info["executable"]),
                version=str(info["version"]),
                implementation=str(info["implementation"]),
                platform_machine=str(info["machine"]),
                observed_by="probe",
            )
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        pass
    return InterpreterIdentity(
        executable=str(python_path),
        version=f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        implementation=platform_module.python_implementation(),
        platform_machine=platform_module.machine(),
        observed_by="declared-double",
    )


@dataclasses.dataclass(frozen=True, slots=True)
class DependencySource:
    """The exact test dependency input bound to a target.

    ``tokens`` are the verbatim ``BuildOptions.test_requires`` tokens (the same
    list cibuildwheel passes to ``pip install``). Local ``-r`` files are hashed
    so the provenance of the dependency source is part of the fingerprint.
    """

    tokens: tuple[str, ...]
    extras: str
    requirement_files: tuple[str, ...]
    content_sha256: dict[str, str]
    input_fingerprint: str

    @property
    def reference(self) -> str:
        return self.requirement_files[0] if self.requirement_files else "<inline-test-requires>"

    def fingerprint_payload(self) -> dict[str, Any]:
        return {
            "tokens": list(self.tokens),
            "extras": self.extras,
            "requirement_files": list(self.requirement_files),
            "content_sha256": dict(sorted(self.content_sha256.items())),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.fingerprint_payload(),
            "reference": self.reference,
            "input_fingerprint": self.input_fingerprint,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        return cls(
            tokens=tuple(str(token) for token in data["tokens"]),
            extras=str(data["extras"]),
            requirement_files=tuple(str(path) for path in data["requirement_files"]),
            content_sha256={
                str(key): str(value) for key, value in dict(data["content_sha256"]).items()
            },
            input_fingerprint=str(data["input_fingerprint"]),
        )

    @classmethod
    def from_test_options(
        cls,
        test_requires: Sequence[str],
        test_extras: str,
        root: Path,
    ) -> Self:
        tokens = tuple(test_requires)
        extras = test_extras or ""
        requirement_files: list[str] = []
        content_hashes: dict[str, str] = {}

        index = 0
        while index < len(tokens):
            token = tokens[index]
            requirement_path: str | None = None
            if token in ("-r", "--requirement") and index + 1 < len(tokens):
                requirement_path = tokens[index + 1]
                index += 2
            elif token.startswith("--requirement="):
                requirement_path = token.split("=", 1)[1]
                index += 1
            else:
                index += 1
                continue

            if requirement_path is None:
                msg = f"{token} requires a requirements file path"
                raise ReadinessError(msg)
            file_path = root / requirement_path
            if not file_path.is_file():
                msg = f"Local test dependency input does not exist: {requirement_path} (resolved under {root})"
                raise ReadinessError(msg)
            requirement_files.append(requirement_path)
            content_hashes[requirement_path] = sha256_file(file_path)

        payload = {
            "tokens": tokens,
            "extras": extras,
            "requirement_files": tuple(requirement_files),
            "content_sha256": content_hashes,
        }
        return cls(
            tokens=tokens,
            extras=extras,
            requirement_files=tuple(requirement_files),
            content_sha256=content_hashes,
            input_fingerprint=fingerprint(payload),
        )


@dataclasses.dataclass(frozen=True, slots=True)
class WheelArtifact:
    relative_path: str
    name: str
    version: str
    sha256: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        return cls(
            relative_path=str(data["relative_path"]),
            name=str(data["name"]),
            version=str(data["version"]),
            sha256=str(data["sha256"]),
            size=int(data["size"]),
        )

    @classmethod
    def from_file(cls, root: Path, path: Path) -> Self:
        relative = path.resolve().relative_to(root.resolve()).as_posix()
        name, version = parse_wheel_filename(path.name)
        return cls(
            relative_path=relative,
            name=name,
            version=version,
            sha256=sha256_file(path),
            size=path.stat().st_size,
        )


def parse_wheel_filename(filename: str) -> tuple[str, str]:
    """Parse the distribution name and version from a wheel file name."""
    stem = filename.removesuffix(".whl")
    parts = stem.split("-")
    if len(parts) < 5:
        return (stem, "0")
    return (parts[0].replace("_", "-"), parts[1])


@dataclasses.dataclass(frozen=True, slots=True)
class TargetApproval:
    target_id: str
    cibw_identifier: str
    approval_id: str
    arch_prefix: tuple[str, ...]
    approved: bool = True
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        return cls(
            target_id=str(data["target_id"]),
            cibw_identifier=str(data["cibw_identifier"]),
            approval_id=str(data["approval_id"]),
            arch_prefix=tuple(str(p) for p in data.get("arch_prefix", ())),
            approved=bool(data.get("approved", True)),
            note=str(data.get("note", "")),
        )


@dataclasses.dataclass(frozen=True, slots=True)
class ApprovalsManifest:
    schema_version: str
    shared_material_group: str
    targets: tuple[TargetApproval, ...]

    @classmethod
    def load(cls, path: Path, host_machine: str) -> Self:
        data = read_json(path)
        raw_targets = data.get("targets", [])
        targets: list[TargetApproval] = []
        for raw in raw_targets:
            approval = TargetApproval.from_dict(raw)
            if not approval.arch_prefix:
                approval = dataclasses.replace(
                    approval,
                    arch_prefix=arch_prefix_for_identifier(approval.cibw_identifier, host_machine),
                )
            targets.append(approval)
        return cls(
            schema_version=str(data.get("schema", APPROVALS_SCHEMA)),
            shared_material_group=str(data["shared_material_group"]),
            targets=tuple(targets),
        )


@dataclasses.dataclass(frozen=True, slots=True)
class ReadinessPlan:
    approval: TargetApproval
    order: int
    interpreter_version_requested: str
    base_python: str
    venv_relative_dir: str
    dependency: DependencySource
    wheel: WheelArtifact
    test_command_raw: str
    test_command_prepared: str
    test_sources: tuple[str, ...]
    test_cwd_relative_dir: str
    binding_fingerprint: str
    shared_material_group: str
    test_selected_by_selector: bool

    def correlation_payload(self) -> dict[str, Any]:
        return {
            "schema": READINESS_SCHEMA,
            "target_id": self.approval.target_id,
            "approval_id": self.approval.approval_id,
            "cibw_identifier": self.approval.cibw_identifier,
            "shared_material_group": self.shared_material_group,
            "interpreter_request": {
                "version": self.interpreter_version_requested,
                "base_python": self.base_python,
            },
            "dependency": self.dependency.fingerprint_payload(),
            "wheel": self.wheel.to_dict(),
            "test_command": {
                "raw": self.test_command_raw,
                "prepared": self.test_command_prepared,
                "sources": list(self.test_sources),
            },
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "approval": self.approval.to_dict(),
            "order": self.order,
            "interpreter_version_requested": self.interpreter_version_requested,
            "base_python": self.base_python,
            "venv_relative_dir": self.venv_relative_dir,
            "dependency": self.dependency.to_dict(),
            "wheel": self.wheel.to_dict(),
            "test_command_raw": self.test_command_raw,
            "test_command_prepared": self.test_command_prepared,
            "test_sources": list(self.test_sources),
            "test_cwd_relative_dir": self.test_cwd_relative_dir,
            "binding_fingerprint": self.binding_fingerprint,
            "shared_material_group": self.shared_material_group,
            "test_selected_by_selector": self.test_selected_by_selector,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        plan = cls(
            approval=TargetApproval.from_dict(dict(data["approval"])),
            order=int(data["order"]),
            interpreter_version_requested=str(data["interpreter_version_requested"]),
            base_python=str(data["base_python"]),
            venv_relative_dir=str(data["venv_relative_dir"]),
            dependency=DependencySource.from_dict(dict(data["dependency"])),
            wheel=WheelArtifact.from_dict(dict(data["wheel"])),
            test_command_raw=str(data["test_command_raw"]),
            test_command_prepared=str(data["test_command_prepared"]),
            test_sources=tuple(str(s) for s in data["test_sources"]),
            test_cwd_relative_dir=str(data["test_cwd_relative_dir"]),
            binding_fingerprint=str(data["binding_fingerprint"]),
            shared_material_group=str(data["shared_material_group"]),
            test_selected_by_selector=bool(data.get("test_selected_by_selector", True)),
        )
        return plan


def build_cibuildwheel_options(
    root: Path,
    platform_name: Literal["linux", "macos", "windows", "pyodide", "android", "ios"] = "macos",
) -> Options:
    """Build real cibuildwheel Options for a drill release root.

    Uses the same configuration cascade (defaults -> ``cibuildwheel.toml`` ->
    overrides -> environment) as ``cibuildwheel.__main__``.
    """
    args = dataclasses.replace(
        CommandLineArguments.defaults(),
        package_dir=root,
        output_dir=root / "wheelhouse",
    )
    return Options(platform=platform_name, command_line_arguments=args, env={})


def plan_target(
    *,
    root: Path,
    approval: TargetApproval,
    order: int,
    build_options: BuildOptions,
    wheel: WheelArtifact,
    base_python: Path,
    interpreter_version_requested: str,
    shared_material_group: str,
    test_selected: bool,
) -> ReadinessPlan:
    """Derive one :class:`ReadinessPlan` from resolved cibuildwheel options."""
    if not build_options.test_command:
        msg = f"Target {approval.target_id} has no test-command; nothing to qualify"
        raise ReadinessError(msg)

    dependency = DependencySource.from_test_options(
        build_options.test_requires,
        build_options.test_extras,
        root,
    )
    prepared_command = prepare_command(
        build_options.test_command,
        project=root,
        package=root.resolve(),
        wheel=root / wheel.relative_path,
    )
    plan = ReadinessPlan(
        approval=approval,
        order=order,
        interpreter_version_requested=interpreter_version_requested,
        base_python=str(base_python),
        venv_relative_dir=f".readiness/venvs/{approval.target_id}",
        dependency=dependency,
        wheel=wheel,
        test_command_raw=build_options.test_command,
        test_command_prepared=prepared_command,
        test_sources=tuple(build_options.test_sources),
        test_cwd_relative_dir=f".readiness/test-cwd/{approval.target_id}",
        binding_fingerprint="",
        shared_material_group=shared_material_group,
        test_selected_by_selector=test_selected,
    )
    binding = plan.correlation_payload()
    object.__setattr__(plan, "binding_fingerprint", fingerprint(binding))
    return plan


def build_plans(
    *,
    root: Path,
    approvals: ApprovalsManifest,
    options: Options,
    wheel: WheelArtifact,
    base_python: Path,
    interpreter_version_requested: str,
) -> list[ReadinessPlan]:
    plans: list[ReadinessPlan] = []
    for order, approval in enumerate(approvals.targets):
        build_options = options.build_options(approval.cibw_identifier)
        test_selected = bool(options.globals.test_selector(approval.cibw_identifier))
        plans.append(
            plan_target(
                root=root,
                approval=approval,
                order=order,
                build_options=build_options,
                wheel=wheel,
                base_python=base_python,
                interpreter_version_requested=interpreter_version_requested,
                shared_material_group=approvals.shared_material_group,
                test_selected=test_selected,
            )
        )
    return plans


class EvidenceLedger:
    """Append-only, hash-chained JSONL evidence for a drill run."""

    def __init__(self, evidence_dir: Path) -> None:
        self.evidence_dir = evidence_dir
        self.ledger_path = evidence_dir / "ledger.jsonl"
        self._records: list[dict[str, Any]] | None = None

    def initialize(self) -> None:
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        (self.evidence_dir / "run-basis").mkdir(exist_ok=True)
        (self.evidence_dir / "test-results").mkdir(exist_ok=True)
        (self.evidence_dir / "install-receipts").mkdir(exist_ok=True)
        (self.evidence_dir / "bindings").mkdir(exist_ok=True)

    def load_records(self) -> list[dict[str, Any]]:
        if self._records is not None:
            return self._records
        if not self.ledger_path.exists():
            self._records = []
            return self._records
        records = [
            json.loads(line)
            for line in self.ledger_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self._records = records
        return records

    @staticmethod
    def compute_record_hash(record_without_hash: Mapping[str, Any]) -> str:
        return fingerprint(dict(record_without_hash))

    def append(
        self,
        *,
        target_id: str,
        stage: str,
        inputs: Mapping[str, Any],
        outcome: str,
        detail: str | None = None,
        phase: str = "rehearse",
        attempt: int = 1,
        invocation: str | None = None,
        clock: Clock = utc_now_iso,
    ) -> dict[str, Any]:
        records = self.load_records()
        previous_hash = (
            str(records[-1]["record_hash"])
            if records and "record_hash" in records[-1]
            else sha256_bytes(b"cibuildwheel-readiness-genesis")
        )
        record: dict[str, Any] = {
            "record_seq": len(records) + 1,
            "target_id": target_id,
            "stage": stage,
            "invocation": invocation,
            "phase": phase,
            "attempt": attempt,
            "recorded_at": clock(),
            "inputs": dict(inputs),
            "outcome": outcome,
            "detail": detail,
            "prev_hash": previous_hash,
        }
        record["record_hash"] = self.compute_record_hash(record)
        with self.ledger_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        records.append(record)
        return record


def default_fault_policy(fault_target_id: str) -> FaultPolicy:
    """Abort the first ``test-requires`` install of the named second target."""

    def policy(target_id: str, stage: str, invocation: str, attempt: int) -> bool:
        return (
            target_id == fault_target_id
            and stage == STAGE_INSTALL
            and invocation == INVOCATION_TEST_REQUIRES
            and attempt == 1
        )

    return policy


class RecordingDouble:
    """Stand-in for cibuildwheel's subprocess/venv/pip layer.

    Every phase records the exact inputs the real integration would pass. The
    environment double materializes a small fake venv (symlink + receipt) and
    probes the real interpreter behind it; the install double simulates pip and
    writes receipts; the test-command double records the shell invocation and
    optionally runs the approved local test script for real.
    """

    def __init__(
        self,
        root: Path,
        ledger: EvidenceLedger,
        *,
        fault_policy: FaultPolicy | None = None,
        clock: Clock = utc_now_iso,
        execute_test_commands: bool = True,
    ) -> None:
        self.root = root
        self.ledger = ledger
        self.fault_policy = fault_policy
        self.clock = clock
        self.execute_test_commands = execute_test_commands

    def venv_python(self, plan: ReadinessPlan) -> Path:
        if sys.platform == "win32":
            return self.root / plan.venv_relative_dir / "Scripts" / "python.exe"
        return self.root / plan.venv_relative_dir / "bin" / "python"

    def create_environment(
        self,
        plan: ReadinessPlan,
        *,
        phase: str,
        attempt: int,
    ) -> InterpreterIdentity:
        venv_path = self.root / plan.venv_relative_dir
        bin_dir = venv_path / ("Scripts" if sys.platform == "win32" else "bin")
        bin_dir.mkdir(parents=True, exist_ok=True)
        python_link = self.venv_python(plan)
        if python_link.exists() or python_link.is_symlink():
            python_link.unlink()
        base_python = Path(plan.base_python)
        if sys.platform == "win32":
            try:
                python_link.symlink_to(base_python)
            except OSError:
                shutil.copy2(base_python, python_link)
        else:
            # The rehearsal double stands in for the venv interpreter. A
            # wrapper (rather than a symlink into a relocated standalone Python
            # distribution) keeps the recorded `python ...` command running the
            # same real interpreter the plan bound, with a valid prefix.
            python_link.write_text(
                f'#!/bin/sh\nexec "{base_python}" "$@"\n',
                encoding="utf-8",
            )
            python_link.chmod(0o755)

        (venv_path / "pyvenv.cfg").write_text(
            f"home = {base_python.parent}\n"
            f"version = {plan.interpreter_version_requested}\n"
            "generator = cibuildwheel-readiness-recording-double\n",
            encoding="utf-8",
        )
        identity = probe_interpreter(python_link)
        activated = activate_virtualenv(venv_path)

        # Mirrors the argv built by cibuildwheel.venv.virtualenv for the
        # virtualenv.pyz backend; the double does not execute it.
        recorded_argv = [
            str(base_python),
            "-sS",
            "virtualenv-app.pyz",
            "--activators=",
            "--no-periodic-update",
            "--no-setuptools",
            "--python",
            str(base_python),
            str(venv_path),
        ]
        inputs: dict[str, Any] = {
            "operation": "cibuildwheel.venv.virtualenv",
            "requested_python_version": plan.interpreter_version_requested,
            "base_python": str(base_python),
            "venv_path": str(venv_path),
            "use_uv": False,
            "argv": recorded_argv,
            "activated_env": {
                "VIRTUAL_ENV": activated.get("VIRTUAL_ENV", str(venv_path)),
                "PATH_prefix": activated["PATH"].split(os.pathsep)[:2],
            },
            "observed_interpreter": identity.to_dict(),
        }
        record = self.ledger.append(
            target_id=plan.approval.target_id,
            stage=STAGE_ENV_CREATE,
            inputs=inputs,
            outcome=OUTCOME_SUCCEEDED,
            phase=phase,
            attempt=attempt,
            clock=self.clock,
        )
        write_json(
            venv_path / "environment-receipt.json",
            {
                "schema": READINESS_SCHEMA,
                "stage": STAGE_ENV_CREATE,
                "record_seq": record["record_seq"],
                "identity": identity.to_dict(),
            },
        )
        return identity

    def install(
        self,
        plan: ReadinessPlan,
        *,
        invocation: str,
        phase: str,
        attempt: int,
    ) -> dict[str, Any]:
        venv_path = self.root / plan.venv_relative_dir
        venv_python = self.venv_python(plan)

        if invocation == INVOCATION_WHEEL:
            install_target = f"{plan.wheel.relative_path}{plan.dependency.extras}"
            pip_args = ["pip", "install", install_target]
            inputs: dict[str, Any] = {
                "operation": "cibuildwheel.platforms.<platform>.test wheel install",
                "invocation": invocation,
                "argv": [*plan.approval.arch_prefix, *pip_args],
                "cwd": str(self.root),
                "env": {"VIRTUAL_ENV": str(venv_path)},
                "resolved_venv_python": str(venv_python),
                "wheel": plan.wheel.to_dict(),
                "wheel_extras": plan.dependency.extras,
            }
        elif invocation == INVOCATION_TEST_REQUIRES:
            # Drift check: the bytes behind the recorded dependency source must
            # still match the plan when installation actually runs.
            rechecked = DependencySource.from_test_options(
                plan.dependency.tokens,
                plan.dependency.extras,
                self.root,
            )
            if rechecked.input_fingerprint != plan.dependency.input_fingerprint:
                msg = (
                    f"Dependency input for {plan.approval.target_id} changed after planning: "
                    f"plan={plan.dependency.input_fingerprint} now={rechecked.input_fingerprint}"
                )
                raise DependencyInputDrift(msg)
            pip_args = ["pip", "install", *plan.dependency.tokens]
            inputs = {
                "operation": "cibuildwheel.platforms.<platform>.test_requires install",
                "invocation": invocation,
                "argv": [*plan.approval.arch_prefix, *pip_args],
                "cwd": str(self.root),
                "env": {"VIRTUAL_ENV": str(venv_path)},
                "resolved_venv_python": str(venv_python),
                "dependency_source": plan.dependency.to_dict(),
                "rechecked_input_fingerprint": rechecked.input_fingerprint,
            }
        else:
            msg = f"Unknown install invocation {invocation!r}"
            raise ReadinessError(msg)

        should_abort = (
            self.fault_policy(plan.approval.target_id, STAGE_INSTALL, invocation, attempt)
            if self.fault_policy is not None
            else False
        )
        outcome = OUTCOME_ABORTED if should_abort else OUTCOME_SUCCEEDED
        detail = (
            "Rehearsal fault injection: dependency installation aborted before completion"
            if should_abort
            else "Recording double: installation inputs recorded; no packages downloaded"
        )
        record = self.ledger.append(
            target_id=plan.approval.target_id,
            stage=STAGE_INSTALL,
            invocation=invocation,
            inputs=inputs,
            outcome=outcome,
            detail=detail,
            phase=phase,
            attempt=attempt,
            clock=self.clock,
        )
        write_json(
            self.ledger.evidence_dir
            / "install-receipts"
            / f"{plan.approval.target_id}-{phase}-{attempt}-{invocation}.json",
            {
                "schema": READINESS_SCHEMA,
                "target_id": plan.approval.target_id,
                "invocation": invocation,
                "argv": inputs["argv"],
                "outcome": outcome,
                "record_seq": record["record_seq"],
                "offline_double": True,
            },
        )
        if should_abort:
            raise StageAborted(
                plan.approval.target_id,
                STAGE_INSTALL,
                invocation,
                int(record["record_seq"]),
                list(inputs["argv"]),
            )
        return record

    def enter_test_command(
        self,
        plan: ReadinessPlan,
        identity: InterpreterIdentity,
        *,
        phase: str,
        attempt: int,
    ) -> dict[str, Any]:
        test_cwd = self.root / plan.test_cwd_relative_dir
        test_cwd.mkdir(parents=True, exist_ok=True)

        # Reuse cibuildwheel's own source-copy helper so the rehearsal places
        # the approved test sources exactly like the real test phase.
        if plan.test_sources:
            copy_test_sources(list(plan.test_sources), self.root, test_cwd)

        binding_path = (
            self.ledger.evidence_dir
            / "bindings"
            / (f"{plan.approval.target_id}-{phase}-{attempt}.json")
        )
        result_path = (
            self.ledger.evidence_dir
            / "test-results"
            / (f"{plan.approval.target_id}-{phase}-{attempt}.json")
        )
        binding = plan.correlation_payload()
        binding["interpreter"] = identity.to_dict()
        binding["observed_interpreter"] = identity.to_dict()
        binding["binding_fingerprint"] = plan.binding_fingerprint
        binding["result_receipt"] = str(result_path.relative_to(self.root))
        write_json(binding_path, binding)

        venv_path = self.root / plan.venv_relative_dir
        env = activate_virtualenv(venv_path)
        env["READINESS_ROOT"] = str(self.root)
        env["READINESS_BINDING_FILE"] = str(binding_path)
        env["READINESS_RESULT_FILE"] = str(result_path)
        env["READINESS_TARGET_ID"] = plan.approval.target_id

        shell_argv = [*plan.approval.arch_prefix, "/bin/sh", "-c", plan.test_command_prepared]
        inputs: dict[str, Any] = {
            "operation": "cibuildwheel.platforms.<platform> test command entry",
            "argv": shell_argv,
            "command_string": plan.test_command_prepared,
            "cwd": str(test_cwd),
            "env": {
                "VIRTUAL_ENV": env.get("VIRTUAL_ENV", str(venv_path)),
                "PATH_prefix": env["PATH"].split(os.pathsep)[:2],
                "READINESS_ROOT": env["READINESS_ROOT"],
                "READINESS_BINDING_FILE": env["READINESS_BINDING_FILE"],
                "READINESS_RESULT_FILE": env["READINESS_RESULT_FILE"],
            },
            "binding_fingerprint": plan.binding_fingerprint,
            "approved_test_sources": list(plan.test_sources),
        }

        execution: dict[str, Any] = {"ran": False}
        outcome = OUTCOME_SUCCEEDED
        detail = "Recording double: test command inputs recorded"
        if self.execute_test_commands:
            # The arch prefix is a platform emulation concern; the offline
            # rehearsal executes the local approved script with the doubled
            # venv interpreter directly and records both argv forms.
            executed_argv = (
                ["/bin/sh", "-c", plan.test_command_prepared]
                if plan.approval.arch_prefix
                else shell_argv
            )
            proc = subprocess.run(
                executed_argv,
                cwd=test_cwd,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=180,
            )
            execution = {
                "ran": True,
                "executed_argv": executed_argv,
                "returncode": proc.returncode,
                "stdout_tail": proc.stdout[-4000:],
                "stderr_tail": proc.stderr[-4000:],
            }
            inputs["execution"] = execution
            if proc.returncode != 0:
                outcome = OUTCOME_FAILED
                detail = f"Approved test script exited with code {proc.returncode}"
            else:
                detail = "Approved local test script ran and wrote its receipt"

        record = self.ledger.append(
            target_id=plan.approval.target_id,
            stage=STAGE_TEST_ENTRY,
            inputs=inputs,
            outcome=outcome,
            detail=detail,
            phase=phase,
            attempt=attempt,
            clock=self.clock,
        )
        if outcome == OUTCOME_FAILED:
            raise TestCommandFailed(
                plan.approval.target_id,
                int(execution.get("returncode", 1)),
                int(record["record_seq"]),
            )
        return record


@dataclasses.dataclass(frozen=True, slots=True)
class Check:
    name: str
    ok: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True, slots=True)
class VerifyReport:
    ok: bool
    checks: tuple[Check, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "checks": [check.to_dict() for check in self.checks]}


@dataclasses.dataclass(frozen=True, slots=True)
class ControlFinding:
    path: str
    classification: str
    reason: str
    mismatches: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True, slots=True)
class TargetOutcome:
    target_id: str
    approval_id: str
    cibw_identifier: str
    status: str
    stage_sequence: tuple[str, ...]
    failure_stage: str | None
    failure_invocation: str | None
    failure_record_seq: int | None
    basis_path: str | None
    test_receipt_path: str | None
    record_seqs: tuple[int, ...]
    recovery: dict[str, Any] | None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True, slots=True)
class DrillOutcome:
    run_id: str
    workdir: str
    evidence_dir: str
    shared_material_group: str
    fault_injection: bool
    scenario_matched: bool
    targets: dict[str, TargetOutcome]
    controls: tuple[ControlFinding, ...]
    verification: VerifyReport

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": READINESS_SCHEMA,
            "run_id": self.run_id,
            "workdir": self.workdir,
            "evidence_dir": self.evidence_dir,
            "shared_material_group": self.shared_material_group,
            "fault_injection": self.fault_injection,
            "scenario_matched": self.scenario_matched,
            "targets": {
                target_id: outcome.to_dict() for target_id, outcome in self.targets.items()
            },
            "controls": [finding.to_dict() for finding in self.controls],
            "verification": self.verification.to_dict(),
        }


@dataclasses.dataclass(frozen=True, slots=True)
class ResumeDecision:
    same_input: bool
    reasons: tuple[str, ...]
    current_dependency_fingerprint: str
    current_wheel_sha256: str
    interpreter_version: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True, slots=True)
class ResumeResult:
    workdir: str
    resumed: tuple[str, ...]
    restart_required: dict[str, tuple[str, ...]]
    targets: dict[str, TargetOutcome]
    controls: tuple[ControlFinding, ...]
    verification: VerifyReport

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": READINESS_SCHEMA,
            "workdir": self.workdir,
            "resumed": list(self.resumed),
            "restart_required": {k: list(v) for k, v in self.restart_required.items()},
            "targets": {
                target_id: outcome.to_dict() for target_id, outcome in self.targets.items()
            },
            "controls": [finding.to_dict() for finding in self.controls],
            "verification": self.verification.to_dict(),
        }


def _is_test_filename(filename: str) -> bool:
    return (filename.startswith("test_") and filename.endswith(".py")) or filename.endswith(
        "_test.py"
    )


def scan_test_directories(root: Path, plans: Sequence[ReadinessPlan]) -> list[ControlFinding]:
    """Classify every test-looking directory under the release root.

    The approved test source directories come from the resolved cibuildwheel
    ``test_sources``. A directory carrying a stale ``readiness-receipt.json``
    (or a legacy/old name) is reported as a control: its identity triple is
    compared against the current shared binding so an old successful run cannot
    be mistaken for the current qualification.
    """
    approved_roots = {(root / source).resolve() for plan in plans for source in plan.test_sources}
    current_wheel_sha = plans[0].wheel.sha256 if plans else None
    current_dependency_fp = plans[0].dependency.input_fingerprint if plans else None
    current_requested_version = plans[0].interpreter_version_requested if plans else None

    findings: list[ControlFinding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        current_dir = Path(dirpath)
        relative_parts = current_dir.relative_to(root).parts
        if relative_parts and relative_parts[0] == ".readiness":
            dirnames[:] = []
            continue
        dirnames[:] = [
            name
            for name in dirnames
            if name not in {".git", "__pycache__", ".venv", "node_modules", ".pytest_cache"}
        ]

        has_test_file = any(_is_test_filename(name) for name in filenames)
        receipt_path = current_dir / "readiness-receipt.json"
        if not has_test_file and not receipt_path.exists():
            continue

        relative = current_dir.relative_to(root).as_posix() or "."
        resolved = current_dir.resolve()
        is_approved = any(
            resolved == approved_root or approved_root in resolved.parents
            for approved_root in approved_roots
        )
        if is_approved:
            findings.append(
                ControlFinding(
                    path=relative,
                    classification=CLASSIFICATION_APPROVED,
                    reason="Listed in the resolved cibuildwheel test-sources for an approved target",
                    mismatches=(),
                )
            )
            continue

        mismatches: list[str] = []
        receipt: Mapping[str, Any] | None = None
        if receipt_path.exists():
            try:
                receipt = read_json(receipt_path)
            except (OSError, json.JSONDecodeError):
                receipt = None
                mismatches.append("readiness-receipt.json is unreadable")
            if receipt is not None:
                legacy_wheel = (receipt.get("wheel") or {}).get("sha256")
                if (
                    current_wheel_sha
                    and isinstance(legacy_wheel, str)
                    and legacy_wheel != current_wheel_sha
                ):
                    mismatches.append(
                        f"wheel identity stale: receipt={legacy_wheel[:16]}… current={current_wheel_sha[:16]}…"
                    )
                legacy_dep = (receipt.get("dependency_input") or {}).get("input_fingerprint")
                if (
                    current_dependency_fp
                    and isinstance(legacy_dep, str)
                    and legacy_dep != current_dependency_fp
                ):
                    mismatches.append("dependency input fingerprint stale")
                legacy_version = (receipt.get("interpreter") or {}).get("version")
                if (
                    current_requested_version
                    and isinstance(legacy_version, str)
                    and not legacy_version.startswith(current_requested_version)
                ):
                    mismatches.append(
                        f"interpreter stale: receipt={legacy_version} current request={current_requested_version}"
                    )

        name_marks_legacy = any(
            token in relative.lower() for token in ("legacy", "old", "archive", "deprecated")
        )
        if receipt is not None or name_marks_legacy:
            if not mismatches:
                mismatches.append("not referenced by any approved target test-sources")
            findings.append(
                ControlFinding(
                    path=relative,
                    classification=CLASSIFICATION_LEGACY_STALE,
                    reason=(
                        "Old test directory/control artifact; its recorded interpreter, dependency "
                        "source and wheel do not match the current approved binding"
                    ),
                    mismatches=tuple(mismatches),
                )
            )
        else:
            findings.append(
                ControlFinding(
                    path=relative,
                    classification=CLASSIFICATION_UNRELATED,
                    reason="Test-looking directory outside the approved test-sources configuration",
                    mismatches=("not referenced by any approved target",),
                )
            )
    return findings


def _target_records(records: Sequence[Mapping[str, Any]], target_id: str) -> list[dict[str, Any]]:
    return [dict(record) for record in records if record.get("target_id") == target_id]


def derive_target_status(target_records: Sequence[Mapping[str, Any]]) -> str:
    has_environment = any(
        record.get("stage") == STAGE_ENV_CREATE and record.get("outcome") == OUTCOME_SUCCEEDED
        for record in target_records
    )
    aborted_requires = any(
        record.get("stage") == STAGE_INSTALL
        and record.get("invocation") == INVOCATION_TEST_REQUIRES
        and record.get("outcome") == OUTCOME_ABORTED
        for record in target_records
    )
    succeeded_requires = any(
        record.get("stage") == STAGE_INSTALL
        and record.get("invocation") == INVOCATION_TEST_REQUIRES
        and record.get("outcome") == OUTCOME_SUCCEEDED
        for record in target_records
    )
    test_passed = any(
        record.get("stage") == STAGE_TEST_ENTRY and record.get("outcome") == OUTCOME_SUCCEEDED
        for record in target_records
    )
    test_failed = any(
        record.get("stage") == STAGE_TEST_ENTRY and record.get("outcome") == OUTCOME_FAILED
        for record in target_records
    )
    if test_passed and succeeded_requires:
        return STATUS_QUALIFIED
    if test_failed:
        return STATUS_TEST_FAILED
    if aborted_requires and not succeeded_requires:
        return STATUS_INSTALL_FAILED
    if has_environment:
        return STATUS_ENV_CREATED
    return STATUS_PENDING


def verify_evidence(evidence_dir: Path) -> VerifyReport:
    """Independently re-check the hash chain, triple bindings and control usage."""
    checks: list[Check] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append(Check(name=name, ok=bool(ok), detail=detail))

    ledger = EvidenceLedger(evidence_dir)
    try:
        records = ledger.load_records()
        add("ledger-readable", True, f"{len(records)} chained records")
    except (OSError, json.JSONDecodeError) as exc:
        add("ledger-readable", False, f"cannot read ledger.jsonl: {exc}")
        return VerifyReport(ok=False, checks=tuple(checks))

    genesis_hash = sha256_bytes(b"cibuildwheel-readiness-genesis")
    chain_problems: list[str] = []
    expected_previous = genesis_hash
    for expected_seq, record in enumerate(records, start=1):
        if record.get("record_seq") != expected_seq:
            chain_problems.append(
                f"sequence gap at line {expected_seq}: seq={record.get('record_seq')}"
            )
        if record.get("prev_hash") != expected_previous:
            chain_problems.append(f"prev_hash mismatch at record #{expected_seq}")
        stored_hash = record.get("record_hash")
        without_hash = {key: value for key, value in record.items() if key != "record_hash"}
        recomputed = EvidenceLedger.compute_record_hash(without_hash)
        if stored_hash != recomputed:
            chain_problems.append(f"record_hash mismatch at record #{expected_seq}")
        expected_previous = str(stored_hash or "")
    add(
        "hash-chain",
        not chain_problems,
        "chain intact" if not chain_problems else "; ".join(chain_problems[:5]),
    )

    plans_path = evidence_dir / "plans.json"
    if not plans_path.is_file():
        add("plans-present", False, "plans.json missing")
        return VerifyReport(ok=False, checks=tuple(checks))
    plans_data = read_json(plans_path)
    plans = [ReadinessPlan.from_dict(dict(item)) for item in plans_data["plans"]]
    add("plans-present", True, f"{len(plans)} target plans")

    root = evidence_dir.parent
    for plan in plans:
        label = plan.approval.target_id
        wheel_path = root / plan.wheel.relative_path
        wheel_ok = wheel_path.is_file() and sha256_file(wheel_path) == plan.wheel.sha256
        add(
            f"wheel-binding:{label}",
            wheel_ok,
            f"{plan.wheel.relative_path} sha256 matches plan"
            if wheel_ok
            else f"wheel missing or hash mismatch: {plan.wheel.relative_path}",
        )

        dependency = DependencySource.from_test_options(
            plan.dependency.tokens,
            plan.dependency.extras,
            root,
        )
        dependency_ok = dependency.input_fingerprint == plan.dependency.input_fingerprint
        add(
            f"dependency-binding:{label}",
            dependency_ok,
            f"{plan.dependency.reference} fingerprint matches plan ({dependency.input_fingerprint[:16]}…)"
            if dependency_ok
            else "dependency input changed or missing",
        )

        target_records = _target_records(records, label)
        stages = [record.get("stage") for record in target_records]
        order_ok = (
            STAGE_ENV_CREATE in stages
            and stages.index(STAGE_ENV_CREATE) < stages.index(STAGE_INSTALL)
            and (
                STAGE_TEST_ENTRY not in stages
                or stages.index(STAGE_INSTALL) < stages.index(STAGE_TEST_ENTRY)
            )
        )
        add(
            f"stage-order:{label}",
            order_ok,
            "environment-create -> dependency-install -> test-command",
        )

        status = derive_target_status(target_records)
        if status == STATUS_QUALIFIED:
            basis_path = evidence_dir / "run-basis" / f"{label}.json"
            basis_ok = basis_path.is_file()
            basis_detail = "run-basis present" if basis_ok else "qualified target missing run-basis"
            if basis_ok:
                basis = read_json(basis_path)
                basis_plan = ReadinessPlan.from_dict(dict(basis["plan"]))
                basis_ok = (
                    basis_plan.binding_fingerprint == plan.binding_fingerprint
                    and str(basis.get("binding_fingerprint")) == basis_plan.binding_fingerprint
                )
                env_records = [
                    record
                    for record in target_records
                    if record.get("stage") == STAGE_ENV_CREATE
                    and record.get("outcome") == OUTCOME_SUCCEEDED
                ]
                env_version = (
                    env_records[-1]["inputs"]["observed_interpreter"]["version"]
                    if env_records
                    else None
                )
                basis_version = (basis.get("observed_interpreter") or {}).get("version")
                if env_version != basis_version:
                    basis_ok = False
                    basis_detail = (
                        f"interpreter mismatch ledger={env_version} basis={basis_version}"
                    )
                elif basis_ok:
                    basis_detail = f"run-basis binding and interpreter {basis_version} match ledger"
                else:
                    basis_detail = "run-basis fingerprint is inconsistent with its embedded plan"
                receipt_rel = basis.get("test_result_receipt")
                receipt_ok = False
                receipt_detail = "no test receipt referenced"
                if receipt_rel:
                    receipt_path = root / str(receipt_rel)
                    if receipt_path.is_file():
                        receipt = read_json(receipt_path)
                        receipt_checks = receipt.get("checks", [])
                        receipt_ok = receipt.get("status") == "passed" and all(
                            bool(check.get("ok")) for check in receipt_checks
                        )
                        receipt_detail = (
                            f"test receipt passed ({len(receipt_checks)} checks)"
                            if receipt_ok
                            else "test receipt failed or has failing checks"
                        )
                add(f"test-receipt:{label}", receipt_ok, receipt_detail)
            add(f"run-basis:{label}", basis_ok, basis_detail)

    control_report_path = evidence_dir / "control-report.json"
    control_ok = control_report_path.is_file()
    legacy_referenced = any("legacy-tests" in canonical_json(record) for record in records)
    add(
        "stale-control-exclusion",
        control_ok and not legacy_referenced,
        "legacy test directory recorded as control and never referenced by stage inputs"
        if control_ok and not legacy_referenced
        else f"control report missing={not control_ok}; legacy path referenced={legacy_referenced}",
    )

    state_path = evidence_dir / "state.json"
    if state_path.is_file():
        state = read_json(state_path)
        mismatches: list[str] = []
        for plan in plans:
            label = plan.approval.target_id
            recorded_status = derive_target_status(_target_records(records, label))
            state_status = (state.get("targets", {}).get(label) or {}).get("status")
            if state_status == STATUS_RESTART_REQUIRED:
                # A recovery decision may supersede the ledger-derived execution
                # state; it must be backed by a failed same-input resume decision.
                resume_markers = [
                    record
                    for record in _target_records(records, label)
                    if record.get("stage") == STAGE_RESUME
                ]
                backed = any(
                    record.get("outcome") == OUTCOME_FAILED
                    and (record.get("inputs", {}).get("decision", {}) or {}).get("same_input")
                    is False
                    for record in resume_markers
                )
                if not backed:
                    mismatches.append(
                        f"{label}: state=restart-required without a failed drift decision"
                    )
            elif state_status != recorded_status:
                mismatches.append(f"{label}: state={state_status} ledger={recorded_status}")
        add(
            "state-consistency",
            not mismatches,
            "state.json matches ledger-derived statuses"
            if not mismatches
            else "; ".join(mismatches),
        )

    overall_ok = all(check.ok for check in checks)
    return VerifyReport(ok=overall_ok, checks=tuple(checks))


def synthesize_demo_wheel(path: Path) -> WheelArtifact:
    """Build a tiny deterministic, fully local pure-Python wheel.

    The wheel stands in for the repaired wheel cibuildwheel would hand to the
    test phase. It is synthesized with stdlib zipfile so the drill needs no
    build backend and no network.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    init_source = (
        '"""Local synthetic package under verification in the readiness drill."""\n\n'
        f'__version__ = "{WHEEL_VERSION}"\n\n\n'
        "def security_probe() -> dict[str, str]:\n"
        '    return {"package": "security_demo", "version": __version__}\n'
    )
    metadata = (
        "Metadata-Version: 2.4\n"
        "Name: security_demo\n"
        f"Version: {WHEEL_VERSION}\n"
        "Summary: Local synthetic wheel for the cibuildwheel offline readiness drill\n"
    )
    wheel_metadata = (
        "Wheel-Version: 1.0\n"
        "Generator: cibuildwheel-readiness-drill\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    )
    members: dict[str, bytes] = {
        "security_demo/__init__.py": init_source.encode("utf-8"),
        f"security_demo-{WHEEL_VERSION}.dist-info/METADATA": metadata.encode("utf-8"),
        f"security_demo-{WHEEL_VERSION}.dist-info/WHEEL": wheel_metadata.encode("utf-8"),
    }

    record_rows: list[str] = []
    for member_name, data in members.items():
        record_digest = hashlib.sha256(data).digest()
        record_hash = "sha256=" + base64.urlsafe_b64encode(record_digest).decode().rstrip("=")
        record_rows.append(f"{member_name},{record_hash},{len(data)}")
    record_text = "\n".join(record_rows) + "\n"
    members[f"security_demo-{WHEEL_VERSION}.dist-info/RECORD"] = record_text.encode("utf-8")

    if path.exists():
        path.unlink()
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for member_name, data in sorted(members.items()):
            zip_info = zipfile.ZipInfo(member_name, date_time=(2026, 12, 4, 0, 0, 0))
            zip_info.compress_type = zipfile.ZIP_DEFLATED
            zip_info.create_system = 3
            archive.writestr(zip_info, data)

    return WheelArtifact(
        relative_path=f"wheelhouse/{DEMO_WHEEL_NAME}",
        name=WHEEL_DISTRIBUTION,
        version=WHEEL_VERSION,
        sha256=sha256_file(path),
        size=path.stat().st_size,
    )


def prepare_release_root(workdir: Path, template_dir: Path | None = None) -> Path:
    """Copy the committed fixture release root and synthesize the local wheel."""
    template = template_dir or default_fixture_dir()
    if not template.is_dir():
        msg = f"Readiness fixture template not found: {template}. Run the drill from a cibuildwheel checkout."
        raise ReadinessError(msg)
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)
    shutil.copytree(template, workdir, dirs_exist_ok=True)
    synthesize_demo_wheel(workdir / "wheelhouse" / DEMO_WHEEL_NAME)
    return workdir


def _recovery_for_install(plan: ReadinessPlan, aborted: StageAborted, root: Path) -> dict[str, Any]:
    return {
        "rule": "resume-from-same-dependency-input",
        "from_stage": STAGE_INSTALL,
        "failed_invocation": aborted.invocation,
        "failed_record_seq": aborted.record_seq,
        "dependency_reference": plan.dependency.reference,
        "dependency_input_fingerprint": plan.dependency.input_fingerprint,
        "binding_fingerprint": plan.binding_fingerprint,
        "instructions": [
            "Environment creation and the wheel install are already confirmed; do not recreate them.",
            (
                "Re-run only the unconfirmed dependency-install (test-requires) step with the same "
                "dependency input: identical requirement file bytes (sha256), tokens and extras."
            ),
            (
                "If the dependency input changes (file content, tokens or extras), or the observed "
                "interpreter or wheel identity changes, reopen from environment-create under a new "
                "binding/approval instead of resuming."
            ),
        ],
        "resume": f"python bin/readiness_drill.py resume --workdir {root}",
    }


def write_run_basis(
    root: Path,
    evidence_dir: Path,
    plan: ReadinessPlan,
    identity: InterpreterIdentity,
    test_record: Mapping[str, Any],
) -> Path:
    target_records = EvidenceLedger(evidence_dir).load_records()
    seqs = [
        int(record["record_seq"])
        for record in target_records
        if record.get("target_id") == plan.approval.target_id
    ]
    result_file = test_record.get("inputs", {}).get("env", {}).get("READINESS_RESULT_FILE")
    receipt_relative: str | None = None
    if isinstance(result_file, str):
        receipt_relative = Path(result_file).resolve().relative_to(root.resolve()).as_posix()
    basis = {
        "schema": BASIS_SCHEMA,
        "target_id": plan.approval.target_id,
        "approval_id": plan.approval.approval_id,
        "cibw_identifier": plan.approval.cibw_identifier,
        "issued_at": utc_now_iso(),
        "plan": plan.to_dict(),
        "observed_interpreter": identity.to_dict(),
        "binding_fingerprint": plan.binding_fingerprint,
        "stage_record_seqs": seqs,
        "ledger": "ledger.jsonl",
        "test_result_receipt": receipt_relative,
        "independent_check": "python bin/readiness_drill.py verify --workdir <workdir>",
    }
    basis_path = evidence_dir / "run-basis" / f"{plan.approval.target_id}.json"
    write_json(basis_path, basis)
    return basis_path


def _outcome_from_exception(
    plan: ReadinessPlan,
    exc: ReadinessError,
    records: Sequence[Mapping[str, Any]],
    root: Path,
) -> TargetOutcome:
    target_records = _target_records(records, plan.approval.target_id)
    sequence = tuple(
        f"{record['stage']}:{record['invocation']}"
        if record.get("invocation")
        else str(record["stage"])
        for record in target_records
    )
    seqs = tuple(int(record["record_seq"]) for record in target_records)
    if isinstance(exc, StageAborted):
        return TargetOutcome(
            target_id=plan.approval.target_id,
            approval_id=plan.approval.approval_id,
            cibw_identifier=plan.approval.cibw_identifier,
            status=STATUS_INSTALL_FAILED,
            stage_sequence=sequence,
            failure_stage=exc.stage,
            failure_invocation=exc.invocation,
            failure_record_seq=exc.record_seq,
            basis_path=None,
            test_receipt_path=None,
            record_seqs=seqs,
            recovery=_recovery_for_install(plan, exc, root),
        )
    if isinstance(exc, TestCommandFailed):
        return TargetOutcome(
            target_id=plan.approval.target_id,
            approval_id=plan.approval.approval_id,
            cibw_identifier=plan.approval.cibw_identifier,
            status=STATUS_TEST_FAILED,
            stage_sequence=sequence,
            failure_stage=STAGE_TEST_ENTRY,
            failure_invocation=None,
            failure_record_seq=exc.record_seq,
            basis_path=None,
            test_receipt_path=None,
            record_seqs=seqs,
            recovery={"rule": "rerun-test-command", "from_stage": STAGE_TEST_ENTRY},
        )
    return TargetOutcome(
        target_id=plan.approval.target_id,
        approval_id=plan.approval.approval_id,
        cibw_identifier=plan.approval.cibw_identifier,
        status=STATUS_RESTART_REQUIRED,
        stage_sequence=sequence,
        failure_stage=STAGE_INSTALL,
        failure_invocation=None,
        failure_record_seq=None,
        basis_path=None,
        test_receipt_path=None,
        record_seqs=seqs,
        recovery={"rule": "full-restart-from-environment-create", "reason": str(exc)},
    )


def _qualified_outcome(
    plan: ReadinessPlan,
    records: Sequence[Mapping[str, Any]],
    basis_path: Path,
    test_record: Mapping[str, Any] | None = None,
) -> TargetOutcome:
    target_records = _target_records(records, plan.approval.target_id)
    sequence = tuple(
        f"{record['stage']}:{record['invocation']}"
        if record.get("invocation")
        else str(record["stage"])
        for record in target_records
    )
    seqs = tuple(int(record["record_seq"]) for record in target_records)
    receipt = None
    if test_record is not None:
        receipt = test_record.get("inputs", {}).get("env", {}).get("READINESS_RESULT_FILE")
    if receipt is None:
        test_records = [r for r in target_records if r.get("stage") == STAGE_TEST_ENTRY]
        if test_records:
            receipt = test_records[-1].get("inputs", {}).get("env", {}).get("READINESS_RESULT_FILE")
    return TargetOutcome(
        target_id=plan.approval.target_id,
        approval_id=plan.approval.approval_id,
        cibw_identifier=plan.approval.cibw_identifier,
        status=STATUS_QUALIFIED,
        stage_sequence=sequence,
        failure_stage=None,
        failure_invocation=None,
        failure_record_seq=None,
        basis_path=str(basis_path),
        test_receipt_path=str(receipt) if isinstance(receipt, str) else None,
        record_seqs=seqs,
        recovery=None,
    )


def build_state(
    *,
    run_id: str,
    phase: str,
    fault_injection: bool,
    plans: Sequence[ReadinessPlan],
    outcomes: Mapping[str, TargetOutcome],
    controls: Sequence[ControlFinding],
    verification: VerifyReport,
) -> dict[str, Any]:
    return {
        "schema": READINESS_SCHEMA,
        "run_id": run_id,
        "phase": phase,
        "updated_at": utc_now_iso(),
        "fault_injection": fault_injection,
        "verification_ok": verification.ok,
        "targets": {
            plan.approval.target_id: {
                "approval_id": plan.approval.approval_id,
                "cibw_identifier": plan.approval.cibw_identifier,
                "status": outcomes[plan.approval.target_id].status,
                "stage_sequence": list(outcomes[plan.approval.target_id].stage_sequence),
                "recovery": outcomes[plan.approval.target_id].recovery,
                "basis": outcomes[plan.approval.target_id].basis_path,
            }
            for plan in plans
        },
        "controls": [finding.to_dict() for finding in controls],
    }


def render_report_text(outcome: DrillOutcome, resume: Mapping[str, Any] | None = None) -> str:
    lines: list[str] = []
    lines.append("=" * 78)
    lines.append("cibuildwheel 安全试验就绪演练报告 (offline readiness drill)")
    lines.append("=" * 78)
    lines.append(f"run_id: {outcome.run_id}")
    lines.append(f"演练根目录: {outcome.workdir}")
    lines.append(f"共享准备材料组: {outcome.shared_material_group}")
    lines.append(
        f"故障注入: {'开启 (第二目标 test-requires 安装中止)' if outcome.fault_injection else '关闭'}"
    )
    lines.append(
        f"证据校验: {'OK' if outcome.verification.ok else 'FAILED'} ({len(outcome.verification.checks)} 项检查)"
    )
    lines.append("")

    for target_outcome in outcome.targets.values():
        lines.append("-" * 78)
        lines.append(
            f"目标 {target_outcome.target_id}  [{target_outcome.cibw_identifier}]  "
            f"批准 {target_outcome.approval_id}"
        )
        lines.append("  记录顺序: " + " -> ".join(target_outcome.stage_sequence))
        if target_outcome.status == STATUS_QUALIFIED:
            lines.append(
                "  判定: 环境已建立且依赖已确认 —— 有资格做安全试验 (ready-for-security-test)"
            )
            lines.append(f"  运行依据: {target_outcome.basis_path}")
            if target_outcome.test_receipt_path:
                lines.append(f"  测试回执: {target_outcome.test_receipt_path}")
        elif target_outcome.status == STATUS_INSTALL_FAILED:
            lines.append(
                "  判定: 环境目录已建好, 但依赖安装未确认 —— 不可进入安全试验 (install-failed)"
            )
            recovery = target_outcome.recovery or {}
            lines.append(
                f"  需恢复步骤: {recovery.get('from_stage', STAGE_INSTALL)} / "
                f"{recovery.get('failed_invocation')} (ledger record #{target_outcome.failure_record_seq})"
            )
            lines.append(f"  恢复规则标识: {recovery.get('rule', '')}")
            lines.append(
                f"  依赖输入指纹: {recovery.get('dependency_input_fingerprint', '')[:24]}…"
            )
            lines.extend(
                f"  恢复规则: {instruction}" for instruction in recovery.get("instructions", [])
            )
            lines.append(f"  恢复命令: {recovery.get('resume', '')}")
        else:
            lines.append(f"  判定: {target_outcome.status}")
            if target_outcome.recovery:
                lines.append(f"  恢复: {target_outcome.recovery}")
        lines.append("")

    lines.append("-" * 78)
    lines.append("旧测试目录对照 (stale control)")
    for finding in outcome.controls:
        tag = {
            CLASSIFICATION_APPROVED: "当前批准",
            CLASSIFICATION_LEGACY_STALE: "旧目录-已排除",
            CLASSIFICATION_UNRELATED: "无关目录",
        }.get(finding.classification, finding.classification)
        lines.append(f"  [{tag}] {finding.path}")
        lines.append(f"      {finding.reason}")
        lines.extend(f"      - {mismatch}" for mismatch in finding.mismatches)
    lines.append("")
    lines.append("-" * 78)
    lines.append(
        "独立核对: .venv/bin/python bin/readiness_drill.py verify --workdir " + outcome.workdir
    )
    lines.append("          (重算 ledger 哈希链、轮包/依赖文件 sha256、运行依据与测试回执)")
    if resume is not None:
        lines.append("")
        lines.append("-" * 78)
        lines.append("恢复演练 (resume from the same dependency input)")
        lines.append(f"  已恢复目标: {', '.join(resume.get('resumed', [])) or '无'}")
        for target_id, reasons in (resume.get("restart_required") or {}).items():
            lines.append(f"  需整体重开: {target_id}: {'; '.join(reasons)}")
    lines.append("=" * 78)
    lines.append(
        "场景验收: "
        + (
            "MATCH —— 可区分可用目标与待恢复步骤, 成功目标依据可独立核对"
            if outcome.scenario_matched
            else "MISMATCH —— 请检查 report.json 与 verification.json"
        )
    )
    lines.append("=" * 78)
    return "\n".join(lines) + "\n"


def write_reports(
    evidence_dir: Path, outcome: DrillOutcome, resume: ResumeResult | None = None
) -> None:
    write_json(evidence_dir / "report.json", outcome.to_dict())
    resume_payload = resume.to_dict() if resume is not None else None
    if resume_payload is not None:
        report_data = read_json(evidence_dir / "report.json")
        report_data["resume"] = resume_payload
        write_json(evidence_dir / "report.json", report_data)
    (evidence_dir / "report.txt").write_text(
        render_report_text(outcome, resume.to_dict() if resume is not None else None),
        encoding="utf-8",
    )


def _scenario_matched(
    *,
    inject_failure: bool,
    plans: Sequence[ReadinessPlan],
    outcomes: Mapping[str, TargetOutcome],
    controls: Sequence[ControlFinding],
    verification: VerifyReport,
    fault_target_id: str,
) -> bool:
    if not verification.ok:
        return False
    approved_ids = [plan.approval.target_id for plan in plans]
    if len(approved_ids) < 2:
        return False
    first_id = approved_ids[0]
    stale = [
        finding for finding in controls if finding.classification == CLASSIFICATION_LEGACY_STALE
    ]
    approved = [
        finding for finding in controls if finding.classification == CLASSIFICATION_APPROVED
    ]
    if not stale or not approved:
        return False
    if inject_failure:
        fault_outcome = outcomes.get(fault_target_id)
        first_outcome = outcomes.get(first_id)
        return (
            first_outcome is not None
            and first_outcome.status == STATUS_QUALIFIED
            and fault_outcome is not None
            and fault_outcome.status == STATUS_INSTALL_FAILED
            and fault_outcome.failure_invocation == INVOCATION_TEST_REQUIRES
        )
    return all(outcome.status == STATUS_QUALIFIED for outcome in outcomes.values())


def run_rehearsal(
    workdir: Path | str,
    *,
    template_dir: Path | str | None = None,
    inject_failure: bool = True,
    fault_target_id: str | None = None,
    execute_test_commands: bool = True,
    clock: Clock = utc_now_iso,
) -> DrillOutcome:
    """Run the full offline acceptance rehearsal in ``workdir``.

    The fixture release root is copied from ``template_dir`` (default: the
    committed ``readiness/fixtures/release-machine``), the local wheel is
    synthesized, real cibuildwheel options are parsed for each approved
    identifier, and the recording doubles execute the three phases. With
    ``inject_failure=True`` the second approved target aborts during its
    ``test-requires`` install.
    """
    root = prepare_release_root(
        Path(workdir), Path(template_dir) if template_dir is not None else None
    )
    run_id = (
        f"drill-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S')}-{sha256_bytes(clock().encode())[:8]}"
    )

    approvals = ApprovalsManifest.load(root / "approvals.json", platform_module.machine())
    options = build_cibuildwheel_options(root)
    wheel = WheelArtifact.from_file(root, root / "wheelhouse" / DEMO_WHEEL_NAME)
    base_python = Path(sys.executable)
    interpreter_version = f"{sys.version_info.major}.{sys.version_info.minor}"
    plans = build_plans(
        root=root,
        approvals=approvals,
        options=options,
        wheel=wheel,
        base_python=base_python,
        interpreter_version_requested=interpreter_version,
    )

    evidence_dir = root / ".readiness"
    ledger = EvidenceLedger(evidence_dir)
    ledger.initialize()
    write_json(
        evidence_dir / "manifest.json",
        {
            "schema": READINESS_SCHEMA,
            "run_id": run_id,
            "started_at": clock(),
            "scenario": "offline-readiness-rehearsal",
            "inject_failure": inject_failure,
            "workdir": str(root),
            "fixture_template": str(
                Path(template_dir) if template_dir is not None else default_fixture_dir()
            ),
        },
    )
    write_json(
        evidence_dir / "plans.json",
        {"schema": READINESS_SCHEMA, "plans": [plan.to_dict() for plan in plans]},
    )

    resolved_fault_target = fault_target_id or approvals.targets[-1].target_id
    policy = default_fault_policy(resolved_fault_target) if inject_failure else None
    double = RecordingDouble(
        root,
        ledger,
        fault_policy=policy,
        clock=clock,
        execute_test_commands=execute_test_commands,
    )

    outcomes: dict[str, TargetOutcome] = {}
    for plan in plans:
        target_id = plan.approval.target_id
        try:
            identity = double.create_environment(plan, phase="rehearse", attempt=1)
            double.install(plan, invocation=INVOCATION_WHEEL, phase="rehearse", attempt=1)
            double.install(plan, invocation=INVOCATION_TEST_REQUIRES, phase="rehearse", attempt=1)
            test_record = double.enter_test_command(plan, identity, phase="rehearse", attempt=1)
        except ReadinessError as exc:
            outcomes[target_id] = _outcome_from_exception(plan, exc, ledger.load_records(), root)
        else:
            basis_path = write_run_basis(root, evidence_dir, plan, identity, test_record)
            outcomes[target_id] = _qualified_outcome(
                plan,
                ledger.load_records(),
                basis_path,
                test_record,
            )

    controls = scan_test_directories(root, plans)
    write_json(
        evidence_dir / "control-report.json",
        {"schema": READINESS_SCHEMA, "findings": [finding.to_dict() for finding in controls]},
    )

    preliminary_verification = verify_evidence(evidence_dir)
    state = build_state(
        run_id=run_id,
        phase="rehearse",
        fault_injection=inject_failure,
        plans=plans,
        outcomes=outcomes,
        controls=controls,
        verification=preliminary_verification,
    )
    write_json(evidence_dir / "state.json", state)

    # Re-verify now that state.json exists so the consistency check is included.
    verification = verify_evidence(evidence_dir)
    write_json(evidence_dir / "verification.json", verification.to_dict())
    if state["verification_ok"] != verification.ok:
        state["verification_ok"] = verification.ok
        write_json(evidence_dir / "state.json", state)

    scenario_matched = _scenario_matched(
        inject_failure=inject_failure,
        plans=plans,
        outcomes=outcomes,
        controls=controls,
        verification=verification,
        fault_target_id=resolved_fault_target,
    )
    outcome = DrillOutcome(
        run_id=run_id,
        workdir=str(root),
        evidence_dir=str(evidence_dir),
        shared_material_group=approvals.shared_material_group,
        fault_injection=inject_failure,
        scenario_matched=scenario_matched,
        targets=outcomes,
        controls=tuple(controls),
        verification=verification,
    )
    write_reports(evidence_dir, outcome)
    # Preserve the exact fault-point verdict; a later resume rewrites
    # report.txt/report.json with the recovered final state.
    shutil.copyfile(evidence_dir / "report.txt", evidence_dir / "report-rehearsal.txt")
    shutil.copyfile(evidence_dir / "report.json", evidence_dir / "report-rehearsal.json")
    return outcome


def check_resume_inputs(root: Path, plan: ReadinessPlan) -> ResumeDecision:
    """Verify a resume reuses the exact same dependency/interpreter/wheel input."""
    reasons: list[str] = []
    dependency = DependencySource.from_test_options(
        plan.dependency.tokens,
        plan.dependency.extras,
        root,
    )
    same_dependency = dependency.input_fingerprint == plan.dependency.input_fingerprint
    if not same_dependency:
        reasons.append(
            f"dependency input fingerprint changed: plan={plan.dependency.input_fingerprint} "
            f"current={dependency.input_fingerprint}"
        )

    wheel_path = root / plan.wheel.relative_path
    wheel_ok = wheel_path.is_file() and sha256_file(wheel_path) == plan.wheel.sha256
    current_wheel_sha = sha256_file(wheel_path) if wheel_path.is_file() else ""
    if not wheel_ok:
        reasons.append("wheel artifact missing or its sha256 changed")

    venv_python = (
        root
        / plan.venv_relative_dir
        / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    )
    interpreter_version = "unknown"
    if venv_python.exists() or venv_python.is_symlink():
        identity = probe_interpreter(venv_python)
        interpreter_version = identity.version
        ledger = EvidenceLedger(root / ".readiness")
        env_records = [
            record
            for record in ledger.load_records()
            if record.get("target_id") == plan.approval.target_id
            and record.get("stage") == STAGE_ENV_CREATE
            and record.get("outcome") == OUTCOME_SUCCEEDED
        ]
        if env_records:
            recorded_version = env_records[-1]["inputs"]["observed_interpreter"]["version"]
            if recorded_version != interpreter_version:
                reasons.append(
                    f"interpreter identity changed: recorded={recorded_version} now={interpreter_version}"
                )
    else:
        reasons.append(f"environment directory/interpreter missing: {plan.venv_relative_dir}")

    return ResumeDecision(
        same_input=not reasons,
        reasons=tuple(reasons),
        current_dependency_fingerprint=dependency.input_fingerprint,
        current_wheel_sha256=current_wheel_sha,
        interpreter_version=interpreter_version,
    )


def resume_run(
    workdir: Path | str,
    *,
    execute_test_commands: bool = True,
    clock: Clock = utc_now_iso,
) -> ResumeResult:
    """Resume a rehearsed run from the unconfirmed stage.

    Targets whose recorded dependency input still matches are resumed at
    ``dependency-install`` (only the missing ``test-requires`` install and the
    test command are appended). Targets whose input changed are flagged for a
    full restart from environment creation.
    """
    root = Path(workdir)
    evidence_dir = root / ".readiness"
    plans_data = read_json(evidence_dir / "plans.json")
    plans = [ReadinessPlan.from_dict(dict(item)) for item in plans_data["plans"]]
    state = read_json(evidence_dir / "state.json")

    ledger = EvidenceLedger(evidence_dir)
    ledger.load_records()
    double = RecordingDouble(
        root,
        ledger,
        fault_policy=None,
        clock=clock,
        execute_test_commands=execute_test_commands,
    )

    outcomes: dict[str, TargetOutcome] = {}
    resumed: list[str] = []
    restart_required: dict[str, tuple[str, ...]] = {}

    for plan in plans:
        target_id = plan.approval.target_id
        prior_status = (state.get("targets", {}).get(target_id) or {}).get("status")
        if prior_status == STATUS_QUALIFIED:
            outcomes[target_id] = _qualified_outcome(
                plan,
                ledger.load_records(),
                evidence_dir / "run-basis" / f"{target_id}.json",
            )
            continue

        decision = check_resume_inputs(root, plan)
        ledger.append(
            target_id=target_id,
            stage=STAGE_RESUME,
            inputs={"decision": decision.to_dict(), "from_stage": STAGE_INSTALL},
            outcome=OUTCOME_SUCCEEDED if decision.same_input else OUTCOME_FAILED,
            detail="Same dependency input confirmed; resuming at dependency-install"
            if decision.same_input
            else "Dependency input changed; full restart required",
            phase="resume",
            attempt=2,
            clock=clock,
        )

        if not decision.same_input:
            restart_required[target_id] = decision.reasons
            outcomes[target_id] = TargetOutcome(
                target_id=target_id,
                approval_id=plan.approval.approval_id,
                cibw_identifier=plan.approval.cibw_identifier,
                status=STATUS_RESTART_REQUIRED,
                stage_sequence=tuple(
                    f"{record['stage']}:{record['invocation']}"
                    if record.get("invocation")
                    else str(record["stage"])
                    for record in _target_records(ledger.load_records(), target_id)
                ),
                failure_stage=STAGE_ENV_CREATE,
                failure_invocation=None,
                failure_record_seq=None,
                basis_path=None,
                test_receipt_path=None,
                record_seqs=tuple(
                    int(record["record_seq"])
                    for record in _target_records(ledger.load_records(), target_id)
                ),
                recovery={
                    "rule": "full-restart-from-environment-create",
                    "reasons": list(decision.reasons),
                },
            )
            continue

        try:
            identity = probe_interpreter(double.venv_python(plan))
            double.install(
                plan,
                invocation=INVOCATION_TEST_REQUIRES,
                phase="resume",
                attempt=2,
            )
            test_record = double.enter_test_command(plan, identity, phase="resume", attempt=2)
        except ReadinessError as exc:
            outcomes[target_id] = _outcome_from_exception(plan, exc, ledger.load_records(), root)
        else:
            basis_path = write_run_basis(root, evidence_dir, plan, identity, test_record)
            outcomes[target_id] = _qualified_outcome(
                plan,
                ledger.load_records(),
                basis_path,
                test_record,
            )
            resumed.append(target_id)

    controls = scan_test_directories(root, plans)
    write_json(
        evidence_dir / "control-report.json",
        {"schema": READINESS_SCHEMA, "findings": [finding.to_dict() for finding in controls]},
    )
    new_state = build_state(
        run_id=state.get("run_id", "drill"),
        phase="resume",
        fault_injection=bool(state.get("fault_injection", True)),
        plans=plans,
        outcomes=outcomes,
        controls=controls,
        verification=VerifyReport(ok=True, checks=()),
    )
    write_json(evidence_dir / "state.json", new_state)

    verification = verify_evidence(evidence_dir)
    write_json(evidence_dir / "verification.json", verification.to_dict())
    new_state["verification_ok"] = verification.ok
    write_json(evidence_dir / "state.json", new_state)

    result = ResumeResult(
        workdir=str(root),
        resumed=tuple(resumed),
        restart_required=restart_required,
        targets=outcomes,
        controls=tuple(controls),
        verification=verification,
    )
    outcome = DrillOutcome(
        run_id=str(state.get("run_id", "drill")),
        workdir=str(root),
        evidence_dir=str(evidence_dir),
        shared_material_group=plans[0].shared_material_group if plans else "",
        fault_injection=bool(state.get("fault_injection", True)),
        scenario_matched=verification.ok
        and not restart_required
        and all(outcome.status == STATUS_QUALIFIED for outcome in outcomes.values()),
        targets=outcomes,
        controls=tuple(controls),
        verification=verification,
    )
    write_reports(evidence_dir, outcome, resume=result)
    return result
