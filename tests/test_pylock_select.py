from __future__ import annotations

import dataclasses
import sys
from pathlib import Path
from typing import TYPE_CHECKING, cast
from unittest import mock

import pytest

from packaging.markers import Marker, UndefinedEnvironmentName, default_environment
from packaging.pylock import (
    ApprovedArtifact,
    Package,
    PackageArchive,
    PackageDirectory,
    PackageSdist,
    PackageVcs,
    PackageWheel,
    Pylock,
    PylockSelectError,
    PylockValidationError,
    SelectionStatus,
    SelectionTarget,
)
from packaging.specifiers import SpecifierSet
from packaging.tags import Tag
from packaging.utils import canonicalize_name
from packaging.version import Version

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

if TYPE_CHECKING:
    from packaging.markers import Environment
    from packaging.utils import NormalizedName


@dataclasses.dataclass
class Platform:
    tags: list[Tag]
    environment: Environment


_py312_linux = Platform(
    tags=[
        Tag("cp312", "cp312", "manylinux_2_17_x86_64"),
        Tag("py3", "none", "any"),
    ],
    environment={
        "implementation_name": "cpython",
        "implementation_version": "3.12.12",
        "os_name": "posix",
        "platform_machine": "x86_64",
        "platform_release": "6.8.0-100-generic",
        "platform_system": "Linux",
        "platform_version": "#100-Ubuntu SMP PREEMPT_DYNAMIC",
        "python_full_version": "3.12.12",
        "platform_python_implementation": "CPython",
        "python_version": "3.12",
        "sys_platform": "linux",
    },
)


def test_smoke_test() -> None:
    pylock_path = Path(__file__).parent / "pylock" / "pylock.spec-example.toml"
    lock = Pylock.from_dict(tomllib.loads(pylock_path.read_text()))
    for package, dist in lock.select(
        tags=_py312_linux.tags,
        environment=_py312_linux.environment,
    ):
        assert isinstance(package, Package)
        assert isinstance(dist, PackageWheel)


@pytest.mark.parametrize(
    "environments",
    [[], [Marker('python_version == "3.14"')]],
)
def test_lock_no_matching_env(environments: list[Marker]) -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        environments=environments,
        packages=[],
    )
    pylock.validate()
    with pytest.raises(
        PylockSelectError,
        match=(
            "Provided environment does not satisfy any of the "
            "environments specified in the lock file"
        ),
    ):
        list(
            pylock.select(
                tags=_py312_linux.tags,
                environment=_py312_linux.environment,
            )
        )


def test_lock_without_environments() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        environments=None,
        packages=[],
    )
    pylock.validate()
    assert not list(
        pylock.select(
            tags=_py312_linux.tags,
            environment=_py312_linux.environment,
        )
    )


def test_lock_require_python_mismatch() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        requires_python=SpecifierSet("==3.14.*"),
        packages=[],
    )
    pylock.validate()
    with pytest.raises(
        PylockSelectError,
        match="provided environment does not satisfy the Python version requirement",
    ):
        list(
            pylock.select(
                tags=_py312_linux.tags,
                environment=_py312_linux.environment,
            )
        )


def test_package_require_python_mismatch() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=cast("NormalizedName", "foo"),
                version=Version("1.0"),
                requires_python=SpecifierSet("==3.14.*"),
                directory=PackageDirectory(path="."),
            ),
        ],
    )
    pylock.validate()
    with pytest.raises(
        PylockSelectError,
        match=(
            r"provided environment does not satisfy the Python version requirement "
            r".* for package 'foo'"
        ),
    ):
        list(
            pylock.select(
                tags=_py312_linux.tags,
                environment=_py312_linux.environment,
            )
        )


def test_package_select_by_marker() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=cast("NormalizedName", "tomli"),
                marker=Marker('python_version < "3.11"'),
                version=Version("1.0"),
                archive=PackageArchive(
                    path="tomli-1.0.tar.gz", hashes={"sha256": "abc123"}
                ),
            ),
            Package(
                name=cast("NormalizedName", "foo"),
                marker=Marker('python_version >= "3.11"'),
                version=Version("1.0"),
                archive=PackageArchive(
                    path="foo-1.0.tar.gz", hashes={"sha256": "abc123"}
                ),
            ),
        ],
    )
    pylock.validate()
    selected = list(
        pylock.select(
            tags=_py312_linux.tags,
            environment=_py312_linux.environment,
        )
    )
    assert len(selected) == 1
    assert selected[0][0].name == "foo"


def test_package_marker_is_evaluated_in_the_lock_file_context() -> None:
    # extra is undefined in the lock file context.
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=cast("NormalizedName", "tomli"),
                marker=Marker('extra == "docs"'),
                version=Version("1.0"),
                archive=PackageArchive(
                    path="tomli-1.0.tar.gz", hashes={"sha256": "abc123"}
                ),
            ),
        ],
    )
    pylock.validate()
    with pytest.raises(UndefinedEnvironmentName, match=r"^'extra'$"):
        list(
            pylock.select(
                tags=_py312_linux.tags,
                environment=_py312_linux.environment,
            )
        )


def test_package_markers_use_one_default_environment() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=canonicalize_name(name),
                marker=Marker("os_name == 'posix'"),
                directory=PackageDirectory(path=f"./{name}"),
            )
            for name in ("foo", "bar")
        ],
    )
    pylock.validate()
    with mock.patch(
        "packaging.markers.default_environment", wraps=default_environment
    ) as detected:
        selected = list(
            pylock.select(tags=_py312_linux.tags, environment=_py312_linux.environment)
        )

    assert [package.name for package, _ in selected] == ["foo", "bar"]
    assert detected.call_count == 1


def test_environments_are_evaluated_in_the_requirement_context() -> None:
    # extras is defined in the lock file context and not in the requirement
    # one, so an environments entry naming it is an error.
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        environments=[Marker('"docs" in extras')],
        packages=[],
    )
    pylock.validate()
    with pytest.raises(UndefinedEnvironmentName, match=r"^'extras'$"):
        list(
            pylock.select(
                tags=_py312_linux.tags,
                environment=_py312_linux.environment,
            )
        )


def test_empty_environments_fail_before_preparing_host_values() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        environments=[],
        packages=[],
    )
    pylock.validate()
    with (
        mock.patch(
            "packaging.markers.default_environment",
            side_effect=AssertionError(
                "An empty environment list needs no host values"
            ),
        ),
        pytest.raises(PylockSelectError),
    ):
        list(
            pylock.select(tags=_py312_linux.tags, environment=_py312_linux.environment)
        )


def test_environment_markers_use_one_default_environment() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        environments=[Marker("os_name == 'nt'"), Marker("os_name == 'posix'")],
        packages=[],
    )
    pylock.validate()
    with mock.patch(
        "packaging.markers.default_environment", wraps=default_environment
    ) as detected:
        selected = list(
            pylock.select(tags=_py312_linux.tags, environment=_py312_linux.environment)
        )

    assert selected == []
    assert detected.call_count == 1


def test_duplicate_packages() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=cast("NormalizedName", "foo"),
                version=Version("1.0"),
                archive=PackageArchive(
                    path="tomli-1.0.tar.gz", hashes={"sha256": "abc123"}
                ),
            ),
            Package(
                name=cast("NormalizedName", "foo"),
                version=Version("2.0"),
                archive=PackageArchive(
                    path="foo-1.0.tar.gz", hashes={"sha256": "abc123"}
                ),
            ),
        ],
    )
    pylock.validate()
    with pytest.raises(
        PylockSelectError,
        match=(
            r"Multiple packages with the name 'foo' are selected "
            r"at packages\[1\] and packages\[0\]"
        ),
    ):
        list(
            pylock.select(
                tags=_py312_linux.tags,
                environment=_py312_linux.environment,
            )
        )


def test_yield_all_types() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=cast("NormalizedName", "foo-archive"),
                archive=PackageArchive(
                    path="tomli-1.0.tar.gz", hashes={"sha256": "abc123"}
                ),
            ),
            Package(
                name=cast("NormalizedName", "foo-directory"),
                directory=PackageDirectory(path="./foo-directory"),
            ),
            Package(
                name=cast("NormalizedName", "foo-vcs"),
                vcs=PackageVcs(
                    type="git", url="https://example.com/foo.git", commit_id="fa123"
                ),
            ),
            Package(
                name=cast("NormalizedName", "foo-sdist"),
                sdist=PackageSdist(
                    path="foo_sdist-1.0.tar.gz",
                    hashes={"sha256": "abc123"},
                ),
            ),
            Package(
                name=cast("NormalizedName", "foo-wheel"),
                wheels=[
                    PackageWheel(
                        name="foo_wheel-1.0-py3-none-any.whl",
                        path="./foo_wheel-1.0-py3-none-any.whl",
                        hashes={"sha256": "abc123"},
                    )
                ],
            ),
        ],
    )
    pylock.validate()
    selected = list(pylock.select())
    assert len(selected) == 5


def test_sdist_fallback() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=cast("NormalizedName", "foo"),
                sdist=PackageSdist(
                    path="foo-1.0.tar.gz",
                    hashes={"sha256": "abc123"},
                ),
                wheels=[
                    PackageWheel(
                        path="./foo-1.0-py5-none-any.whl",
                        hashes={"sha256": "abc123"},
                    )
                ],
            ),
        ],
    )
    selected = list(pylock.select())
    assert len(selected) == 1
    assert isinstance(selected[0][1], PackageSdist)


def test_missing_sdist_fallback() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=cast("NormalizedName", "foo"),
                wheels=[
                    PackageWheel(
                        name="foo-1.0-py5-none-any.whl",
                        path="./foo-1.0-py5-none-any.whl",
                        hashes={"sha256": "abc123"},
                    )
                ],
            ),
        ],
    )
    pylock.validate()
    with pytest.raises(
        PylockSelectError, match=r"No wheel found matching .* and no sdist available"
    ):
        list(pylock.select())


def test_empty_tags_selects_sdist_instead_of_host_compatible_wheel() -> None:
    pylock = _pylock_with_wheel_and_sdist()

    selected = list(
        pylock.select(
            tags=[],
            environment=_py312_linux.environment,
        )
    )

    assert len(selected) == 1
    assert isinstance(selected[0][1], PackageSdist)


def test_empty_tags_rejects_wheel_only_lock() -> None:
    pylock = _pylock_with_wheel_and_sdist(include_sdist=False)

    with pytest.raises(
        PylockSelectError, match=r"No wheel found matching .* and no sdist available"
    ):
        list(
            pylock.select(
                tags=[],
                environment=_py312_linux.environment,
            )
        )


def _pylock_with_wheel_and_sdist(
    *, wheel_python_tag: str | None = "py3", include_sdist: bool = True
) -> Pylock:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=cast("NormalizedName", "foo"),
                sdist=(
                    PackageSdist(
                        path="foo-1.0.tar.gz",
                        hashes={"sha256": "abc123"},
                    )
                    if include_sdist
                    else None
                ),
                wheels=(
                    [
                        PackageWheel(
                            path=f"./foo-1.0-{wheel_python_tag}-none-any.whl",
                            hashes={"sha256": "abc123"},
                        )
                    ]
                    if wheel_python_tag is not None
                    else []
                ),
            ),
        ],
    )
    pylock.validate()
    return pylock


@pytest.mark.parametrize(
    ("wheel_python_tag", "include_sdist", "prefer_sdist", "expected_type", "called"),
    [
        ("py3", True, False, PackageWheel, True),
        ("py3", True, True, PackageSdist, True),
        ("py5", True, True, PackageSdist, True),
        ("py3", False, True, PackageWheel, False),
        (None, True, False, PackageSdist, True),
    ],
    ids=[
        "compatible-wheel-predicate-false",
        "sdist-predicate-true",
        "sdist-predicate-true-incompatible-wheel",
        "compatible-wheel-no-sdist",
        "sdist-only-predicate-false",
    ],
)
def test_prefer_sdist_predicate(
    wheel_python_tag: str | None,
    include_sdist: bool,
    prefer_sdist: bool,
    expected_type: type[object],
    called: bool,
) -> None:
    names: list[NormalizedName] = []

    def predicate(name: NormalizedName) -> bool:
        names.append(name)
        return prefer_sdist

    selected = list(
        _pylock_with_wheel_and_sdist(
            wheel_python_tag=wheel_python_tag,
            include_sdist=include_sdist,
        ).select(
            tags=_py312_linux.tags,
            environment=_py312_linux.environment,
            prefer_sdist_predicate=predicate,
        )
    )

    assert len(selected) == 1
    assert isinstance(selected[0][1], expected_type)
    assert names == (["foo"] if called else [])


@pytest.mark.parametrize(
    ("extras", "dependency_groups", "expected"),
    [
        (None, None, ["foo", "foo-dev"]),  # select default_groups
        (None, ["dev"], ["foo", "foo-dev"]),  # same as default_groups
        (None, [], ["foo"]),  # select no groups
        (None, ["docs"], ["foo", "foo-docs"]),
        (None, ["dev", "docs"], ["foo", "foo-dev", "foo-docs"]),
        ([], None, ["foo", "foo-dev"]),
        (["feat1"], None, ["foo", "foo-dev", "foo-feat1"]),
        (["feat2"], None, ["foo", "foo-dev", "foo-feat2"]),
        (["feat1", "feat2"], None, ["foo", "foo-dev", "foo-feat1", "foo-feat2"]),
        (["feat1", "feat2"], ["docs"], ["foo", "foo-docs", "foo-feat1", "foo-feat2"]),
    ],
)
def test_extras_and_groups(
    extras: list[str] | None,
    dependency_groups: list[str] | None,
    expected: list[str],
) -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        extras=[cast("NormalizedName", "feat1"), cast("NormalizedName", "feat2")],
        dependency_groups=["dev", "docs"],
        default_groups=["dev"],
        packages=[
            Package(
                name=cast("NormalizedName", "foo"),
                directory=PackageDirectory(path="./foo"),
            ),
            Package(
                name=cast("NormalizedName", "foo-dev"),
                directory=PackageDirectory(path="./foo-dev"),
                marker=Marker("'dev' in dependency_groups"),
            ),
            Package(
                name=cast("NormalizedName", "foo-docs"),
                directory=PackageDirectory(path="./foo-docs"),
                marker=Marker("'docs' in dependency_groups"),
            ),
            Package(
                name=cast("NormalizedName", "foo-feat1"),
                directory=PackageDirectory(path="./foo-feat1"),
                marker=Marker("'feat1' in extras"),
            ),
            Package(
                name=cast("NormalizedName", "foo-feat2"),
                directory=PackageDirectory(path="./foo-feat2"),
                marker=Marker("'feat2' in extras"),
            ),
        ],
    )
    pylock.validate()
    selected_names = [
        package.name
        for package, _ in pylock.select(
            extras=extras,
            dependency_groups=dependency_groups,
        )
    ]
    assert selected_names == expected


def test_python_prerelease() -> None:
    """Python pre-release versions are not PEP 440 compliant.
    Test that Pylock.requires_python supports that.
    """
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="repro",
        requires_python=SpecifierSet(">=3.12"),
        packages=[
            Package(
                name=cast("NormalizedName", "pkga"),
                requires_python=SpecifierSet(">=3.12"),
                directory=PackageDirectory(path="./pkga"),
            )
        ],
    )
    env = default_environment()
    env["python_full_version"] = "3.15.0a8+"
    list(pylock.select(environment=env))


def test_unknown_extras() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        extras=cast("list[NormalizedName]", ["x1", "x2"]),
        packages=[],
    )
    pylock.validate()
    with pytest.raises(PylockSelectError, match=r"Undeclared extras: x3, x4"):
        list(pylock.select(extras=["X1", "x3", "x4"]))


def test_unknown_groups() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        dependency_groups=["g1", "g2"],
        packages=[],
    )
    pylock.validate()
    with pytest.raises(
        PylockSelectError, match=r"Undeclared dependency groups: g3, g4"
    ):
        list(pylock.select(dependency_groups=["G1", "g3", "g4"]))


def test_unknown_groups_default_groups() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        dependency_groups=["g1", "g2"],
        default_groups=["dg1", "dg2"],
        packages=[],
    )
    pylock.validate()
    with pytest.raises(
        PylockSelectError, match=r"Undeclared dependency groups: g3, g4"
    ):
        list(pylock.select(dependency_groups=["G1", "DG1", "g3", "g4"]))


_py312_windows = Platform(
    tags=[Tag("cp312", "cp312", "win_amd64"), Tag("py3", "none", "any")],
    environment={
        "implementation_name": "cpython",
        "implementation_version": "3.12.12",
        "os_name": "nt",
        "platform_machine": "AMD64",
        "platform_release": "10",
        "platform_system": "Windows",
        "platform_version": "10.0.26100",
        "python_full_version": "3.12.12",
        "platform_python_implementation": "CPython",
        "python_version": "3.12",
        "sys_platform": "win32",
    },
)

_LINUX_WHEEL = "demo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"
_WINDOWS_WHEEL = "demo-1.0-cp312-cp312-win_amd64.whl"
_PURE_WHEEL = "demo-1.0-py3-none-any.whl"
_LINUX_HASH = "a" * 64
_WINDOWS_HASH = "b" * 64
_PURE_HASH = "c" * 64


def _audit_fixture(
    *,
    wheels: list[PackageWheel] | None = None,
    approved: list[ApprovedArtifact] | None = None,
    packages: list[Package] | None = None,
) -> Pylock:
    if packages is None:
        packages = [
            Package(
                name=cast("NormalizedName", "demo"),
                version=Version("1.0"),
                wheels=wheels
                or [
                    PackageWheel(
                        name=_LINUX_WHEEL,
                        path=f"./{_LINUX_WHEEL}",
                        hashes={"sha256": _LINUX_HASH},
                    ),
                    PackageWheel(
                        name=_WINDOWS_WHEEL,
                        path=f"./{_WINDOWS_WHEEL}",
                        hashes={"sha256": _WINDOWS_HASH},
                    ),
                ],
            )
        ]
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="release-service",
        packages=packages,
        approved_artifacts=approved,
    )
    pylock.validate()
    return pylock


def _linux_target() -> SelectionTarget:
    return SelectionTarget(
        name="cpython-3.12-linux-x86_64",
        tags=_py312_linux.tags,
        environment=_py312_linux.environment,
    )


def _windows_target() -> SelectionTarget:
    return SelectionTarget(
        name="cpython-3.12-windows-amd64",
        tags=_py312_windows.tags,
        environment=_py312_windows.environment,
    )


def test_audit_two_targets_same_version_two_wheels() -> None:
    pylock = _audit_fixture(
        approved=[
            ApprovedArtifact(
                filename=_LINUX_WHEEL,
                hashes={"sha256": _LINUX_HASH},
                evidence="SEC-42 linux rebuild",
            )
        ]
    )

    linux, windows = pylock.audit_targets([_linux_target(), _windows_target()])

    # Same lock entry and same version; the target decides the wheel.
    assert [result.artifact.filename for result in linux.results] == [_LINUX_WHEEL]
    assert [result.artifact.filename for result in windows.results] == [_WINDOWS_WHEEL]
    assert linux.results[0].status is SelectionStatus.APPROVED
    assert linux.results[0].approved is not None
    assert windows.results[0].status is SelectionStatus.PATCH_EVIDENCE_MISSING
    assert windows.results[0].approved is None
    assert linux.ok is True
    assert windows.ok is False
    assert [result.status for result in windows.failures] == [
        SelectionStatus.PATCH_EVIDENCE_MISSING
    ]
    assert linux.results[0].matched_tags == {
        Tag("cp312", "cp312", "manylinux_2_17_x86_64")
    }
    assert windows.results[0].matched_tags == {
        Tag("cp312", "cp312", "win_amd64")
    }
    # Both compatible wheels are reported for the target that failed.
    assert [wheel.filename for wheel in windows.results[0].candidates] == [
        _WINDOWS_WHEEL
    ]


def test_audit_keeps_tag_priority_and_does_not_swap_to_approved_wheel() -> None:
    pylock = _audit_fixture(
        wheels=[
            PackageWheel(
                name=_PURE_WHEEL, path=f"./{_PURE_WHEEL}",
                hashes={"sha256": _PURE_HASH},
            ),
            PackageWheel(
                name=_LINUX_WHEEL, path=f"./{_LINUX_WHEEL}",
                hashes={"sha256": _LINUX_HASH},
            ),
        ],
        approved=[
            ApprovedArtifact(filename=_PURE_WHEEL, hashes={"sha256": _PURE_HASH})
        ],
    )

    (linux,) = pylock.audit_targets([_linux_target()])

    # The manylinux wheel ranks above the pure wheel even though only the
    # pure wheel is approved. The audit reports the gap; it does not swap.
    result = linux.results[0]
    assert result.artifact.filename == _LINUX_WHEEL
    assert result.status is SelectionStatus.PATCH_EVIDENCE_MISSING
    assert [wheel.filename for wheel in result.candidates] == [
        _LINUX_WHEEL,
        _PURE_WHEEL,
    ]


def test_audit_no_compatible_artifact_is_distinct_from_missing_evidence() -> None:
    pylock = _audit_fixture(
        packages=[
            Package(
                name=cast("NormalizedName", "demo"),
                version=Version("1.0"),
                wheels=[
                    PackageWheel(
                        name=_WINDOWS_WHEEL, path=f"./{_WINDOWS_WHEEL}",
                        hashes={"sha256": _WINDOWS_HASH},
                    )
                ],
            )
        ],
        approved=[
            ApprovedArtifact(
                filename=_WINDOWS_WHEEL, hashes={"sha256": _WINDOWS_HASH}
            )
        ],
    )

    (linux,) = pylock.audit_targets([_linux_target()])

    result = linux.results[0]
    assert result.status is SelectionStatus.NO_COMPATIBLE_ARTIFACT
    assert result.artifact is None
    assert result.candidates == []
    assert result.approved is None
    assert linux.ok is False
    assert [item.status for item in linux.failures] == [
        SelectionStatus.NO_COMPATIBLE_ARTIFACT
    ]


def test_audit_approval_is_bound_to_hash_not_version_or_name() -> None:
    pylock = _audit_fixture(
        approved=[
            ApprovedArtifact(
                filename=_LINUX_WHEEL,
                hashes={"sha256": "d" * 64},  # same name, different build
            )
        ]
    )

    (linux,) = pylock.audit_targets([_linux_target()])

    assert linux.results[0].artifact.filename == _LINUX_WHEEL
    assert linux.results[0].status is SelectionStatus.PATCH_EVIDENCE_MISSING


def test_audit_direct_sources_are_not_applicable() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="release-service",
        packages=[
            Package(
                name=cast("NormalizedName", "from-git"),
                vcs=PackageVcs(
                    type="git", url="https://g.c/from-git.git", commit_id="a" * 40
                ),
            )
        ],
    )
    pylock.validate()

    (target,) = pylock.audit_targets([_linux_target()])
    result = target.results[0]
    assert result.status is SelectionStatus.NOT_APPLICABLE
    assert result.artifact is not None
    assert result.artifact_filename is None
    assert result.explanation == "not applicable: the package has a direct source"
    assert target.ok is True
    assert target.failures == []


def test_audit_reuses_select_constraints() -> None:
    pylock = _audit_fixture(
        approved=[
            ApprovedArtifact(
                filename=_LINUX_WHEEL, hashes={"sha256": _LINUX_HASH}
            )
        ]
    )

    with pytest.raises(PylockSelectError, match="Undeclared extras: docs"):
        pylock.audit_targets([_linux_target()], extras=["docs"])


def test_approved_artifacts_roundtrip_and_validation() -> None:
    data = {
        "lock-version": "1.0",
        "created-by": "release-service",
        "packages": [],
        "approved-artifacts": [
            {
                "filename": _LINUX_WHEEL,
                "hashes": {"sha256": _LINUX_HASH},
                "evidence": "SEC-42",
            }
        ],
    }
    pylock = Pylock.from_dict(data)
    assert pylock.approved_artifacts == [
        ApprovedArtifact(
            filename=_LINUX_WHEEL,
            hashes={"sha256": _LINUX_HASH},
            evidence="SEC-42",
        )
    ]
    assert pylock.to_dict() == data
    assert Pylock.from_dict(pylock.to_dict()) == pylock

    for bad, message in [
        (
            {"filename": _LINUX_WHEEL, "hashes": {}},
            "At least one hash must be provided",
        ),
        (
            {"filename": "", "hashes": {"sha256": _LINUX_HASH}},
            "Approved artifact must have a file name",
        ),
        (
            {"hashes": {"sha256": _LINUX_HASH}},
            "Missing required value in 'approved-artifacts[0].filename'",
        ),
    ]:
        with pytest.raises(PylockValidationError) as exc_info:
            Pylock.from_dict(
                {
                    "lock-version": "1.0",
                    "created-by": "release-service",
                    "packages": [],
                    "approved-artifacts": [bad],
                }
            )
        assert message in str(exc_info.value)


def test_audit_records_unselectable_target_without_losing_others() -> None:
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="release-service",
        requires_python=SpecifierSet("==3.12.*"),
        packages=[
            Package(
                name=cast("NormalizedName", "demo"),
                version=Version("1.0"),
                wheels=[
                    PackageWheel(
                        name=_LINUX_WHEEL,
                        path=f"./{_LINUX_WHEEL}",
                        hashes={"sha256": _LINUX_HASH},
                    )
                ],
            )
        ],
        approved_artifacts=[
            ApprovedArtifact(filename=_LINUX_WHEEL, hashes={"sha256": _LINUX_HASH})
        ],
    )
    pylock.validate()
    too_new = SelectionTarget(
        name="cpython-3.14-linux-x86_64",
        tags=_py312_linux.tags,
        environment={
            **_py312_linux.environment,
            "python_full_version": "3.14.0",
            "python_version": "3.14",
        },
    )

    linux, unsupported = pylock.audit_targets([_linux_target(), too_new])

    assert linux.ok is True
    assert [result.artifact.filename for result in linux.results] == [_LINUX_WHEEL]
    assert unsupported.ok is False
    assert unsupported.results == ()
    assert unsupported.error is not None
    assert "does not satisfy the Python version requirement" in str(
        unsupported.error
    )


def test_audit_caller_approvals_combine_with_lock_approvals() -> None:
    pylock = _audit_fixture(
        approved=[
            ApprovedArtifact(
                filename=_LINUX_WHEEL,
                hashes={"sha256": _LINUX_HASH},
                evidence="lock approval",
            )
        ]
    )

    (linux,) = pylock.audit_targets(
        [_linux_target()],
        approved_artifacts=[
            ApprovedArtifact(
                filename=_WINDOWS_WHEEL,
                hashes={"sha256": _WINDOWS_HASH},
                evidence="caller approval",
            )
        ],
    )

    result = linux.results[0]
    assert result.status is SelectionStatus.APPROVED
    assert result.approved is not None
    assert result.approved.evidence == "lock approval"
    assert result.explanation == (
        f"approved: {_LINUX_WHEEL} (lock approval)"
    )


def test_audit_result_explanations_distinguish_failure_modes() -> None:
    pylock = _audit_fixture()
    (windows,) = pylock.audit_targets([_windows_target()])
    result = windows.results[0]
    assert result.status is SelectionStatus.PATCH_EVIDENCE_MISSING
    assert result.explanation == (
        f"patch evidence missing: selected {_WINDOWS_WHEEL} "
        "is not covered by an approval"
    )

    wheel_only = _audit_fixture(
        packages=[
            Package(
                name=cast("NormalizedName", "demo"),
                version=Version("1.0"),
                wheels=[
                    PackageWheel(
                        name=_WINDOWS_WHEEL,
                        path=f"./{_WINDOWS_WHEEL}",
                        hashes={"sha256": _WINDOWS_HASH},
                    )
                ],
            )
        ]
    )
    (linux,) = wheel_only.audit_targets([_linux_target()])
    assert linux.results[0].status is SelectionStatus.NO_COMPATIBLE_ARTIFACT
    assert linux.results[0].explanation.startswith("no compatible artifact:")


def test_audit_sdist_fallback_and_approval() -> None:
    sdist = PackageSdist(path="./demo-1.0.tar.gz", hashes={"sha256": "e" * 64})
    pylock = _audit_fixture(
        packages=[
            Package(
                name=cast("NormalizedName", "demo"),
                version=Version("1.0"),
                sdist=sdist,
                wheels=[
                    PackageWheel(
                        name=_WINDOWS_WHEEL,
                        path=f"./{_WINDOWS_WHEEL}",
                        hashes={"sha256": _WINDOWS_HASH},
                    )
                ],
            )
        ],
        approved=[
            ApprovedArtifact(
                filename="demo-1.0.tar.gz", hashes={"sha256": "e" * 64}
            )
        ],
    )

    (linux,) = pylock.audit_targets([_linux_target()])

    result = linux.results[0]
    assert isinstance(result.artifact, PackageSdist)
    assert result.status is SelectionStatus.APPROVED
    assert result.matched_tags == frozenset()
    # The Windows wheel does not match the Linux target, so only the sdist
    # was a candidate; failing back to it is still covered by its own hash.
    assert [item.filename for item in result.candidates] == ["demo-1.0.tar.gz"]
    assert result.explanation == "approved: demo-1.0.tar.gz"
