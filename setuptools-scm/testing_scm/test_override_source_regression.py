"""Regression: per-project vs global pretend-version overrides in one process.

CI can pin a version for one distribution through
``SETUPTOOLS_SCM_PRETEND_VERSION_FOR_<NORMALIZED_NAME>`` and can also set a
process-wide default through ``SETUPTOOLS_SCM_PRETEND_VERSION``.  The two
channels can deliberately carry the *same* version string, so a test that only
compares ``METADATA``/``__version__`` strings cannot tell which configuration
was actually consumed -- and an override resolved for one package must not
stick to the next package prepared in the same process.

These tests drive the real setuptools metadata path
(``setuptools.build_meta.prepare_metadata_for_build_wheel`` -> the registered
``setuptools_scm.infer_version`` finalize hook -> real pyproject/TOML config
reading and SCM version derivation) for two throwaway git packages that are
alternated inside a single pytest process.

Source attribution is observed independently of the version string by
recording which ``EnvReader`` candidate variable the real lookup selects.  The
module also contains a source-wrong control: when only the global channel is
left, a claim that the project-specific channel was hit must be rejected even
though the displayed version is unchanged.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from typing import Iterator

import pytest

from setuptools import build_meta
from vcs_versioning._overrides import dist_env_suffix
from vcs_versioning._overrides import env_var_name
from vcs_versioning.overrides import EnvReader

GLOBAL_PRETEND_VAR = "SETUPTOOLS_SCM_PRETEND_VERSION"
"""Process-wide override consulted after every distribution-specific variant."""

SHARED_APPROVED_VERSION = "2.3.4"
"""Same value planted in both the project-specific and the global channel."""

RESTORE_TAG = "1.0.0"
"""Clean tag used by the final no-override SCM build."""

_TOOL_PREFIX = "SETUPTOOLS_SCM"
_VERSION_ASSIGNMENT_RE = re.compile(
    r"^__version__\s*=\s*version\s*=\s*['\"](?P<version>[^'\"]+)['\"]",
    re.MULTILINE,
)
_METADATA_VERSION_RE = re.compile(r"^Version:\s*(?P<version>\S+)\s*$", re.MULTILINE)


@dataclass(frozen=True)
class LocalPackage:
    """A throwaway local distribution with its own git checkout."""

    key: str
    directory: Path
    package_module: str
    declared_name: str


@dataclass(frozen=True)
class SourceHit:
    """One ``PRETEND_VERSION`` lookup as observed at the real ``EnvReader``."""

    dist_name: str | None
    hit_env_var: str | None
    hit_value: str | None
    read_value: str | None
    candidates: tuple[str, ...]


@dataclass(frozen=True)
class MetadataObservation:
    """Everything observable from one real metadata preparation."""

    version: str
    package_version: str
    dist_info: str
    metadata_path: Path


def _git(
    directory: Path, *arguments: str, check: bool = True
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["git", *arguments],
        cwd=directory,
        capture_output=True,
        text=True,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"git {' '.join(arguments)} failed in {directory}:\n{result.stderr}"
        )
    return result


def write_pyproject(
    directory: Path, *, declared_name: str, package_module: str
) -> None:
    """Write a minimal pyproject that opts into setuptools-scm inference."""
    (directory / "pyproject.toml").write_text(
        f"""\
[build-system]
requires = ["setuptools>=64", "setuptools-scm"]
build-backend = "setuptools.build_meta"

[project]
name = "{declared_name}"
dynamic = ["version"]

[tool.setuptools]
packages = ["{package_module}"]

[tool.setuptools_scm]
write_to_source = true
version_file = "{package_module}/_version.py"
""",
        encoding="utf-8",
    )


def create_local_package(
    base_directory: Path,
    *,
    key: str,
    declared_name: str,
    package_module: str,
    tag: str = RESTORE_TAG,
) -> LocalPackage:
    """Create and commit a minimal git-backed local package."""
    directory = base_directory / key
    package_directory = directory / package_module
    package_directory.mkdir(parents=True, exist_ok=True)
    (package_directory / "__init__.py").write_text(
        '"""Fixture package for override-source regression."""\n',
        encoding="utf-8",
    )
    write_pyproject(
        directory, declared_name=declared_name, package_module=package_module
    )

    _git(directory, "init", "-q")
    _git(directory, "config", "user.email", "regression@example.com")
    _git(directory, "config", "user.name", "regression test")
    _git(directory, "add", ".")
    _git(directory, "commit", "-q", "-m", f"initial {key} package")
    _git(directory, "tag", tag)

    return LocalPackage(
        key=key,
        directory=directory,
        package_module=package_module,
        declared_name=declared_name,
    )


def move_tag_to_head(package: LocalPackage, tag: str) -> None:
    """Point *tag* at the current HEAD of the package's throwaway repo."""
    _git(package.directory, "tag", "-d", tag, check=False)
    _git(package.directory, "tag", tag)


@contextmanager
def _working_directory(directory: Path) -> Iterator[None]:
    previous = Path.cwd()
    os.chdir(directory)
    try:
        yield
    finally:
        os.chdir(previous)


def read_generated_package_version(package: LocalPackage) -> str:
    """Read ``__version__`` from the version file setuptools-scm wrote in-package."""
    version_file = package.directory / package.package_module / "_version.py"
    content = version_file.read_text(encoding="utf-8")
    match = _VERSION_ASSIGNMENT_RE.search(content)
    assert match is not None, f"no ``__version__`` assignment found in {version_file}"
    return match.group("version")


def prepare_metadata(
    package: LocalPackage,
    metadata_directory: Path,
) -> MetadataObservation:
    """Run the real PEP 517 metadata hook in-process for *package*.

    ``prepare_metadata_for_build_wheel`` drives setuptools' ``dist_info``
    command, which runs the registered ``setuptools_scm.infer_version``
    finalize hook against the package's own pyproject.toml and git checkout.
    """
    metadata_directory.mkdir(parents=True, exist_ok=True)
    previous_argv = sys.argv[:]
    try:
        with _working_directory(package.directory):
            dist_info = build_meta.prepare_metadata_for_build_wheel(
                str(metadata_directory)
            )
    finally:
        sys.argv = previous_argv

    metadata_path = metadata_directory / dist_info / "METADATA"
    metadata_text = metadata_path.read_text(encoding="utf-8")
    metadata_match = _METADATA_VERSION_RE.search(metadata_text)
    assert metadata_match is not None, f"``Version:`` missing from {metadata_path}"

    return MetadataObservation(
        version=metadata_match.group("version"),
        package_version=read_generated_package_version(package),
        dist_info=dist_info,
        metadata_path=metadata_path,
    )


def assert_hit_source(hit: SourceHit, *, expected_env_var: str) -> None:
    """Assert the real reader selected exactly *expected_env_var*."""
    __tracebackhide__ = True
    assert hit.hit_env_var == expected_env_var, (
        f"source attribution wrong for dist_name={hit.dist_name!r}: "
        f"expected {expected_env_var!r}, reader selected {hit.hit_env_var!r} "
        f"(value={hit.hit_value!r}); lookup order was {hit.candidates!r}"
    )
    assert (
        hit.read_value == hit.hit_value
    ), "spy observation must agree with the value the real reader returned"


@pytest.fixture
def pretend_source_hits(monkeypatch: pytest.MonkeyPatch) -> list[SourceHit]:
    """Record the env variable actually selected by every PRETEND_VERSION read.

    The spy keeps the real ``EnvReader.read`` implementation and only observes
    its candidate resolution, so source attribution does not depend on the
    resulting version string.
    """
    hits: list[SourceHit] = []
    original_read = EnvReader.read

    def recording_read(
        self: EnvReader,
        name: str,
        *,
        split: str | None = None,
        default: Any = None,
    ) -> str | list[str] | None:
        if name == "PRETEND_VERSION":
            candidates = self.candidate_names(name)
            selected = next(
                (
                    candidate
                    for candidate in candidates
                    if self.env.get(candidate) is not None
                ),
                None,
            )
            # The real pretend-version lookup always calls read("PRETEND_VERSION")
            # without split/default, so delegate with exactly that signature.
            value = original_read(self, name)
            hits.append(
                SourceHit(
                    dist_name=self.dist_name,
                    hit_env_var=selected,
                    hit_value=self.env.get(selected) if selected is not None else None,
                    read_value=value,
                    candidates=candidates,
                )
            )
            return value
        if split is not None:
            return original_read(self, name, split=split, default=default)
        if default is not None:
            return original_read(self, name, default=default)
        return original_read(self, name)

    monkeypatch.setattr(EnvReader, "read", recording_read)
    return hits


@pytest.mark.parametrize(
    ("declared_name", "expected_suffix", "expected_variable"),
    [
        ("ci-alpha", "CI_ALPHA", f"{_TOOL_PREFIX}_PRETEND_VERSION_FOR_CI_ALPHA"),
        ("Ci.Alpha", "CI_ALPHA", f"{_TOOL_PREFIX}_PRETEND_VERSION_FOR_CI_ALPHA"),
        ("ci_alpha", "CI_ALPHA", f"{_TOOL_PREFIX}_PRETEND_VERSION_FOR_CI_ALPHA"),
        ("CI-ALPHA", "CI_ALPHA", f"{_TOOL_PREFIX}_PRETEND_VERSION_FOR_CI_ALPHA"),
        (
            "my.cool_pkg",
            "MY_COOL_PKG",
            f"{_TOOL_PREFIX}_PRETEND_VERSION_FOR_MY_COOL_PKG",
        ),
    ],
)
def test_project_override_name_normalization(
    declared_name: str,
    expected_suffix: str,
    expected_variable: str,
) -> None:
    """Every legal spelling of a distribution maps to one env suffix."""
    assert dist_env_suffix(declared_name) == expected_suffix
    assert (
        env_var_name(_TOOL_PREFIX, "PRETEND_VERSION", declared_name)
        == expected_variable
    )


def test_alternating_packages_precedence_normalization_and_no_leak(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pretend_source_hits: list[SourceHit],
) -> None:
    """Two packages alternate in one process across override phases.

    Phase 1 plants identical values in each package's project-specific channel
    and in the global channel and alternates metadata preparation.  Phase 2
    withdraws alpha's project-specific variable and re-spells its declared
    name.  Phase 3 removes every override and restores real SCM derivation.
    """
    packages_root = tmp_path / "packages"
    alpha = create_local_package(
        packages_root,
        key="alpha",
        declared_name="ci-alpha",
        package_module="alpha_pkg",
    )
    beta = create_local_package(
        packages_root,
        key="beta",
        declared_name="ci-beta",
        package_module="beta_pkg",
    )
    metadata_root = tmp_path / "metadata"

    alpha_project_var = env_var_name(
        _TOOL_PREFIX, "PRETEND_VERSION", alpha.declared_name
    )
    beta_project_var = env_var_name(_TOOL_PREFIX, "PRETEND_VERSION", beta.declared_name)
    assert alpha_project_var == f"{_TOOL_PREFIX}_PRETEND_VERSION_FOR_CI_ALPHA"
    assert beta_project_var == f"{_TOOL_PREFIX}_PRETEND_VERSION_FOR_CI_BETA"

    # Both channels carry the *same* value: version strings alone cannot
    # attribute the result to a source, which is why the spy is the oracle.
    monkeypatch.setenv(GLOBAL_PRETEND_VAR, SHARED_APPROVED_VERSION)
    monkeypatch.setenv(alpha_project_var, SHARED_APPROVED_VERSION)
    monkeypatch.setenv(beta_project_var, SHARED_APPROVED_VERSION)

    # ---- Phase 1: A, B, A, B interleaving with all channels present -------
    phase_one_plan = [
        (alpha, "phase1-alpha-1"),
        (beta, "phase1-beta-1"),
        (alpha, "phase1-alpha-2"),
        (beta, "phase1-beta-2"),
    ]
    for package, label in phase_one_plan:
        observation = prepare_metadata(package, metadata_root / label)
        assert observation.version == SHARED_APPROVED_VERSION
        assert observation.package_version == SHARED_APPROVED_VERSION

    phase_one_hits = list(pretend_source_hits)
    assert [hit.hit_env_var for hit in phase_one_hits] == [
        alpha_project_var,
        beta_project_var,
        alpha_project_var,
        beta_project_var,
    ]
    for hit in phase_one_hits:
        assert hit.hit_env_var != GLOBAL_PRETEND_VAR
        assert hit.read_value == SHARED_APPROVED_VERSION
        assert hit.hit_value == SHARED_APPROVED_VERSION

    # The project-specific lookup of one package never resolves the other's
    # variable, and alternating back to alpha still sees alpha's own key.
    for hit in phase_one_hits:
        if hit.dist_name == "ci-alpha":
            assert_hit_source(hit, expected_env_var=alpha_project_var)
        else:
            assert hit.dist_name == "ci-beta"
            assert_hit_source(hit, expected_env_var=beta_project_var)

    # ---- Phase 2: drop alpha's project setting and change its spelling -----
    monkeypatch.delenv(alpha_project_var, raising=False)
    renamed_name = "Ci.Alpha"
    write_pyproject(
        alpha.directory, declared_name=renamed_name, package_module=alpha.package_module
    )
    _git(alpha.directory, "add", "pyproject.toml")
    _git(alpha.directory, "commit", "-q", "-m", "switch declared spelling")
    alpha = LocalPackage(
        key=alpha.key,
        directory=alpha.directory,
        package_module=alpha.package_module,
        declared_name=renamed_name,
    )
    renamed_alpha_var = env_var_name(_TOOL_PREFIX, "PRETEND_VERSION", renamed_name)
    # Canonicalization makes the new spelling address the same normalized key.
    assert renamed_alpha_var == alpha_project_var

    phase_two_start = len(pretend_source_hits)
    phase_two_plan = [
        (alpha, "phase2-alpha-1"),
        (beta, "phase2-beta-1"),
        (alpha, "phase2-alpha-2"),
    ]
    for package, label in phase_two_plan:
        observation = prepare_metadata(package, metadata_root / label)
        assert observation.version == SHARED_APPROVED_VERSION
        assert observation.package_version == SHARED_APPROVED_VERSION

    phase_two_hits = pretend_source_hits[phase_two_start:]
    assert [hit.hit_env_var for hit in phase_two_hits] == [
        GLOBAL_PRETEND_VAR,
        beta_project_var,
        GLOBAL_PRETEND_VAR,
    ]

    alpha_phase_two_hits = [
        hit for hit in phase_two_hits if hit.dist_name == renamed_name
    ]
    assert len(alpha_phase_two_hits) == 2
    for hit in alpha_phase_two_hits:
        assert_hit_source(hit, expected_env_var=GLOBAL_PRETEND_VAR)
        # The fresh spelling reached the config and was normalized into the
        # first candidate even though that variable is no longer set.
        assert hit.candidates[0] == renamed_alpha_var
        assert hit.candidates[2] == GLOBAL_PRETEND_VAR

    beta_phase_two_hits = [hit for hit in phase_two_hits if hit.dist_name == "ci-beta"]
    assert len(beta_phase_two_hits) == 1
    # Withdrawing alpha's project override and renaming alpha must not change
    # beta's source: beta's project channel still beats the shared global.
    assert_hit_source(beta_phase_two_hits[0], expected_env_var=beta_project_var)

    # ---- Phase 3: remove overrides and restore the SCM-derived build -------
    monkeypatch.delenv(GLOBAL_PRETEND_VAR, raising=False)
    monkeypatch.delenv(beta_project_var, raising=False)
    move_tag_to_head(alpha, RESTORE_TAG)
    move_tag_to_head(beta, RESTORE_TAG)

    phase_three_start = len(pretend_source_hits)
    for package, label in [
        (alpha, "phase3-alpha"),
        (beta, "phase3-beta"),
    ]:
        observation = prepare_metadata(package, metadata_root / label)
        assert observation.version == RESTORE_TAG
        assert observation.package_version == RESTORE_TAG
        assert observation.version != SHARED_APPROVED_VERSION

    phase_three_hits = pretend_source_hits[phase_three_start:]
    assert [hit.hit_env_var for hit in phase_three_hits] == [None, None]
    assert all(hit.read_value is None for hit in phase_three_hits)


def test_string_only_version_assertion_is_caught_by_source_wrong_control(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pretend_source_hits: list[SourceHit],
) -> None:
    """Control proving the source oracle catches a wrong source attribution.

    With project and global values identical, a string-only test would report
    the same version for a project-hit build and a global-fallback build.  This
    control builds both regimes and verifies that attributing the global-only
    build to the project channel is rejected by the source-aware assertion.
    """
    package = create_local_package(
        tmp_path / "control-packages",
        key="control",
        declared_name="ctrl-pkg",
        package_module="ctrl_pkg",
    )
    project_var = env_var_name(_TOOL_PREFIX, "PRETEND_VERSION", package.declared_name)
    assert project_var == f"{_TOOL_PREFIX}_PRETEND_VERSION_FOR_CTRL_PKG"

    monkeypatch.setenv(GLOBAL_PRETEND_VAR, SHARED_APPROVED_VERSION)
    monkeypatch.setenv(project_var, SHARED_APPROVED_VERSION)

    project_observation = prepare_metadata(package, tmp_path / "control-meta-project")
    project_hit = pretend_source_hits[-1]
    assert project_observation.version == SHARED_APPROVED_VERSION
    assert project_observation.package_version == SHARED_APPROVED_VERSION
    assert_hit_source(project_hit, expected_env_var=project_var)

    # Withdraw only the project-specific setting; the global value is identical.
    monkeypatch.delenv(project_var, raising=False)
    global_observation = prepare_metadata(package, tmp_path / "control-meta-global")
    global_hit = pretend_source_hits[-1]

    # The version string -- and the in-package version -- are indistinguishable
    # across the two source regimes, which is exactly why string-only tests
    # cannot verify the approval source.
    assert global_observation.version == project_observation.version
    assert global_observation.package_version == project_observation.package_version
    assert global_hit.hit_env_var == GLOBAL_PRETEND_VAR

    # A source-wrong claim (project override still consumed) must be identified
    # by the source-aware control instead of being hidden by the equal string.
    with pytest.raises(AssertionError, match="FOR_CTRL_PKG"):
        assert_hit_source(global_hit, expected_env_var=project_var)

    # The correct attribution for the same observation passes.
    assert_hit_source(global_hit, expected_env_var=GLOBAL_PRETEND_VAR)
