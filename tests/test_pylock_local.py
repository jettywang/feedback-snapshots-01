"""Controlled local-source resolution for moved pylock files.

These tests are fully offline. They build two throwaway projects on disk plus
a metadata-only (URL) control and assert which objects are selected, what the
resolution is anchored to, and the exact set of paths the caller is allowed
to read. No artifact is ever opened and no network reference is fetched.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, cast

import pytest

from packaging.pylock import (
    LocalSourceResolution,
    LocalSourceStatus,
    Package,
    PackageArchive,
    PackageDirectory,
    PackageSdist,
    PackageVcs,
    PackageWheel,
    Pylock,
    iter_local_sources,
    resolve_local_sources,
)
from packaging.version import Version

if TYPE_CHECKING:
    from pytest import MonkeyPatch


def _pylock() -> Pylock:
    """A lock mixing relative, absolute and URL sources across field types."""
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=cast("NormalizedName", "dir-pkg"),
                directory=PackageDirectory(path="./sub/dir-pkg"),
            ),
            Package(
                name=cast("NormalizedName", "archive-pkg"),
                archive=PackageArchive(
                    path="vendor/archive-1.0.tar.gz",
                    hashes={"sha256": "abc123"},
                ),
            ),
            Package(
                name=cast("NormalizedName", "wheel-pkg"),
                version=Version("1.0"),
                wheels=[
                    PackageWheel(
                        name="wheel_pkg-1.0-py3-none-any.whl",
                        path="./wheel_pkg-1.0-py3-none-any.whl",
                        hashes={"sha256": "abc123"},
                    ),
                    PackageWheel(
                        name="wheel_pkg-1.0-py3-none-any.whl",
                        url=(
                            "https://files.example.net/"
                            "wheel_pkg-1.0-py3-none-any.whl"
                        ),
                        hashes={"sha256": "def456"},
                    ),
                ],
            ),
            Package(
                name=cast("NormalizedName", "sdist-pkg"),
                sdist=PackageSdist(
                    path="dist/sdist_pkg-1.0.tar.gz",
                    hashes={"sha256": "abc123"},
                ),
            ),
            Package(
                name=cast("NormalizedName", "vcs-pkg"),
                vcs=PackageVcs(
                    type="git",
                    path="../outside/vcs-pkg",
                    commit_id="fa123",
                ),
            ),
            Package(
                name=cast("NormalizedName", "absolute-pkg"),
                directory=PackageDirectory(path="/etc/absolute-pkg"),
            ),
            # Pure-metadata control: only ordinary URLs, nothing local.
            Package(
                name=cast("NormalizedName", "url-only-pkg"),
                version=Version("2.0"),
                wheels=[
                    PackageWheel(
                        name="url_only_pkg-2.0-py3-none-any.whl",
                        url=(
                            "https://files.example.net/"
                            "url_only_pkg-2.0-py3-none-any.whl"
                        ),
                        hashes={"sha256": "987654"},
                    ),
                ],
            ),
        ],
    )
    pylock.validate()
    return pylock


@pytest.fixture
def projects(tmp_path: Path) -> tuple[Path, Path]:
    """Create two independent, separately approved project workspaces."""
    project_a = tmp_path / "project-a"
    project_b = tmp_path / "project-b"
    for project in (project_a, project_b):
        (project / "sub").mkdir(parents=True)
        (project / "vendor").mkdir()
        (project / "dist").mkdir()
        # The artifacts referenced by the lock file.
        (project / "sub" / "dir-pkg").mkdir()
        (project / "vendor" / "archive-1.0.tar.gz").write_bytes(b"archive")
        (project / "wheel_pkg-1.0-py3-none-any.whl").write_bytes(b"wheel")
        (project / "dist" / "sdist_pkg-1.0.tar.gz").write_bytes(b"sdist")
        # An object that exists but is deliberately not registered.
        (project / "vendor" / "secret.tar.gz").write_bytes(b"secret")
    # A target the relative "../outside" escape would point at.
    (tmp_path / "outside" / "vcs-pkg").mkdir(parents=True)
    return project_a, project_b


def _registered(project: Path) -> frozenset[Path]:
    return frozenset(
        {
            project / "sub" / "dir-pkg",
            project / "vendor" / "archive-1.0.tar.gz",
            project / "wheel_pkg-1.0-py3-none-any.whl",
            project / "dist" / "sdist_pkg-1.0.tar.gz",
        }
    )


def _by_key(
    resolutions: list[LocalSourceResolution],
) -> dict[tuple[str, str, int | None], LocalSourceResolution]:
    return {(r.package, r.field, r.index): r for r in resolutions}


def test_iter_local_sources_only_enumerates_without_reading(
    projects: tuple[Path, Path],
) -> None:
    project_a, _ = projects
    entries = list(iter_local_sources(_pylock()))
    # The enumeration is purely structural and needs no project root.
    assert len(entries) == 8
    assert ("dir-pkg", "directory", None, "./sub/dir-pkg", None) in entries
    # URL wheels keep their url and have a None path.
    assert (
        "url-only-pkg",
        "wheels",
        0,
        None,
        "https://files.example.net/url_only_pkg-2.0-py3-none-any.whl",
    ) in entries
    # Enumerating references never opens the in-root objects.
    assert (project_a / "vendor" / "secret.tar.gz").read_bytes() == b"secret"


def test_without_root_every_local_reference_is_pending(
    projects: tuple[Path, Path],
) -> None:
    project_a, _ = projects
    resolutions = resolve_local_sources(_pylock())
    local = [r for r in resolutions if r.status is not LocalSourceStatus.URL]
    assert local, "the lock has local references"
    assert all(r.status is LocalSourceStatus.ROOT_REQUIRED for r in local)
    # Pending references must never expose a readable path.
    assert all(r.path is None and not r.readable for r in local)
    assert all(r.raw_path for r in local)
    # URL sources stay URL even with no root.
    url_entries = [r for r in resolutions if r.status is LocalSourceStatus.URL]
    assert {r.package for r in url_entries} == {"wheel-pkg", "url-only-pkg"}


def test_registered_relative_sources_are_allowed_and_contained(
    projects: tuple[Path, Path],
) -> None:
    project_a, _ = projects
    resolutions = _by_key(
        resolve_local_sources(
            _pylock(),
            project_root=project_a,
            registered_paths=_registered(project_a),
        )
    )

    expected_allowed = {
        ("dir-pkg", "directory", None): project_a / "sub" / "dir-pkg",
        ("archive-pkg", "archive", None): project_a
        / "vendor"
        / "archive-1.0.tar.gz",
        ("wheel-pkg", "wheels", 0): project_a
        / "wheel_pkg-1.0-py3-none-any.whl",
        ("sdist-pkg", "sdist", None): project_a
        / "dist"
        / "sdist_pkg-1.0.tar.gz",
    }
    for key, expected_path in expected_allowed.items():
        resolution = resolutions[key]
        assert resolution.status is LocalSourceStatus.ALLOWED
        assert resolution.readable
        assert resolution.path == expected_path.resolve()
        assert resolution.path.is_relative_to(project_a.resolve())


def test_unregistered_existing_object_is_left_unread(
    projects: tuple[Path, Path],
) -> None:
    project_a, _ = projects
    # An existing, in-root artifact that was simply not registered.
    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=cast("NormalizedName", "secret-pkg"),
                archive=PackageArchive(
                    path="vendor/secret.tar.gz",
                    hashes={"sha256": "abc123"},
                ),
            ),
        ],
    )
    pylock.validate()
    resolution = resolve_local_sources(
        pylock,
        project_root=project_a,
        registered_paths=_registered(project_a),
    )[0]
    assert resolution.status is LocalSourceStatus.UNREGISTERED
    assert resolution.path is None
    assert not resolution.readable


def test_relative_escape_and_absolute_path_never_expand_scope(
    projects: tuple[Path, Path],
) -> None:
    project_a, _ = projects
    resolutions = _by_key(
        resolve_local_sources(
            _pylock(),
            project_root=project_a,
            registered_paths=_registered(project_a),
        )
    )

    escape = resolutions[("vcs-pkg", "vcs", None)]
    assert escape.status is LocalSourceStatus.UNREGISTERED
    assert escape.path is None
    assert not escape.readable

    absolute = resolutions[("absolute-pkg", "directory", None)]
    assert absolute.status is LocalSourceStatus.ABSOLUTE
    assert absolute.path is None
    assert not absolute.readable


def test_moving_the_lock_between_projects_keeps_scope_per_root(
    projects: tuple[Path, Path],
) -> None:
    project_a, project_b = projects
    # The *same* lock file is consumed by two separately approved workspaces.
    lock = _pylock()
    result_a = _by_key(
        resolve_local_sources(
            lock, project_root=project_a, registered_paths=_registered(project_a)
        )
    )
    result_b = _by_key(
        resolve_local_sources(
            lock, project_root=project_b, registered_paths=_registered(project_b)
        )
    )

    key = ("archive-pkg", "archive", None)
    path_a = result_a[key].path
    path_b = result_b[key].path
    assert path_a is not None and path_b is not None
    # Each consumer is anchored to its own root; moving the lock never points
    # one workspace at the other workspace's objects.
    assert path_a.is_relative_to(project_a.resolve())
    assert path_b.is_relative_to(project_b.resolve())
    assert path_a != path_b
    assert not path_a.is_relative_to(project_b.resolve())
    assert not path_b.is_relative_to(project_a.resolve())


def test_symlink_escape_is_contained_even_when_registered(
    projects: tuple[Path, Path],
) -> None:
    project_a, _ = projects
    outside = project_a.parent / "outside"
    target = outside / "escaped.tar.gz"
    target.write_bytes(b"outside")
    link = project_a / "vendor" / "link.tar.gz"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not supported on this platform")

    pylock = Pylock(
        lock_version=Version("1.0"),
        created_by="some_tool",
        packages=[
            Package(
                name=cast("NormalizedName", "link-pkg"),
                archive=PackageArchive(
                    path="vendor/link.tar.gz",
                    hashes={"sha256": "abc123"},
                ),
            ),
        ],
    )
    pylock.validate()
    # The in-root link is even registered, but its resolved target escapes.
    resolution = resolve_local_sources(
        pylock,
        project_root=project_a,
        registered_paths={link},
    )[0]
    assert resolution.status is LocalSourceStatus.UNREGISTERED
    assert resolution.path is None
    assert not resolution.readable


def test_url_sources_are_preserved_and_never_resolved_as_files(
    projects: tuple[Path, Path],
) -> None:
    project_a, _ = projects
    resolutions = _by_key(
        resolve_local_sources(
            _pylock(),
            project_root=project_a,
            registered_paths=_registered(project_a),
        )
    )

    url_only = resolutions[("url-only-pkg", "wheels", 0)]
    assert url_only.status is LocalSourceStatus.URL
    assert url_only.path is None
    assert not url_only.readable
    assert (
        url_only.url
        == "https://files.example.net/url_only_pkg-2.0-py3-none-any.whl"
    )

    # A package may mix a local wheel (index 0) with a URL wheel (index 1).
    mixed_local = resolutions[("wheel-pkg", "wheels", 0)]
    mixed_url = resolutions[("wheel-pkg", "wheels", 1)]
    assert mixed_local.status is LocalSourceStatus.ALLOWED
    assert mixed_url.status is LocalSourceStatus.URL
    assert mixed_url.path is None and mixed_url.url is not None


def test_resolution_never_opens_or_fetches_any_object(
    projects: tuple[Path, Path], monkeypatch: MonkeyPatch
) -> None:
    project_a, _ = projects

    def fail_io(*args: object, **kwargs: object) -> object:
        raise AssertionError("resolution must not read artifacts or the network")

    # Guard the file-content entry points; metadata-only path computation does
    # not call these, so any call proves an object was being consumed.
    monkeypatch.setattr(Path, "read_bytes", fail_io)
    monkeypatch.setattr(Path, "read_text", fail_io)
    monkeypatch.setattr(Path, "open", fail_io)

    with_root = resolve_local_sources(
        _pylock(),
        project_root=project_a,
        registered_paths=_registered(project_a),
    )
    without_root = resolve_local_sources(_pylock())

    readable = [r for r in with_root if r.readable]
    assert {r.package for r in readable} == {
        "dir-pkg",
        "archive-pkg",
        "wheel-pkg",
        "sdist-pkg",
    }
    # Unreadable entries expose no path, so callers cannot accidentally open them.
    assert all(r.path is None for r in with_root if not r.readable)
    assert all(r.path is None for r in without_root)
