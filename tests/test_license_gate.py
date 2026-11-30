# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import io
import pathlib
import tarfile
import zipfile

import pytest
from packaging.metadata import Metadata, parse_email
from packaging.utils import parse_wheel_filename

from tests.license_gate import (
    ArtifactResult,
    check_artifact,
    check_artifacts,
    load_artifact,
    main,
)

# Two wheels built from the same source distribution.  They carry files with
# the same basename (``LICENSE``) at different relative paths, and the second
# wheel declares a ``LICENSE`` that only the first wheel contains.
PASSING_WHEEL = "demo-1.0-py3-none-any.whl"
INCOMPLETE_WHEEL = "demo-1.0-py3-none-manylinux_2_17_x86_64.whl"
HISTORICAL_WHEEL = "demo-0.9-py3-none-any.whl"
NEW_MISSING_WHEEL = "demo-1.0-py3-none-win_amd64.whl"
DUPLICATE_WHEEL = "demo-1.0-py3-none-win32.whl"
OLD_DECLARATION_WHEEL = "demo-1.0-py3-none-macosx_11_0_arm64.whl"


def _build_wheel(
    directory: pathlib.Path,
    filename: str,
    metadata_version: str,
    declarations: tuple[str, ...] = (),
    attached: tuple[str, ...] = (),
) -> pathlib.Path:
    """Write a small real wheel and return its path."""
    name, version, _build, _tags = parse_wheel_filename(filename)
    dist_info = f"{name}-{version}.dist-info"

    metadata_lines = [
        f"Metadata-Version: {metadata_version}",
        f"Name: {name}",
        f"Version: {version}",
        *(f"License-File: {declared}" for declared in declarations),
    ]
    metadata = "\n".join(metadata_lines) + "\n\nA demo distribution.\n"

    path = directory / filename
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            f"{dist_info}/WHEEL",
            "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\n"
            "Tag: py3-none-any\n",
        )
        archive.writestr(f"{dist_info}/METADATA", metadata)
        archive.writestr(f"{name}/__init__.py", "")
        for relative in attached:
            archive.writestr(
                f"{dist_info}/licenses/{relative}",
                f"license contents for {relative}\n",
            )
    return path


@pytest.fixture()
def wheels(tmp_path: pathlib.Path) -> dict[str, pathlib.Path]:
    paths = {
        PASSING_WHEEL: _build_wheel(
            tmp_path,
            PASSING_WHEEL,
            "2.4",
            declarations=("LICENSE", "docs/LICENSE"),
            attached=("LICENSE", "docs/LICENSE"),
        ),
        INCOMPLETE_WHEEL: _build_wheel(
            tmp_path,
            INCOMPLETE_WHEEL,
            "2.4",
            declarations=("LICENSE", "legal/LICENSE"),
            attached=("legal/LICENSE",),
        ),
        HISTORICAL_WHEEL: _build_wheel(
            tmp_path,
            HISTORICAL_WHEEL,
            "2.3",
            attached=("LICENSE",),
        ),
        NEW_MISSING_WHEEL: _build_wheel(
            tmp_path,
            NEW_MISSING_WHEEL,
            "2.4",
            declarations=("NOTICE",),
        ),
        DUPLICATE_WHEEL: _build_wheel(
            tmp_path,
            DUPLICATE_WHEEL,
            "2.4",
            declarations=("LICENSE", "LICENSE"),
            attached=("LICENSE",),
        ),
        OLD_DECLARATION_WHEEL: _build_wheel(
            tmp_path,
            OLD_DECLARATION_WHEEL,
            "2.3",
            declarations=("LICENSE",),
            attached=("LICENSE",),
        ),
    }
    assert all(path.is_file() for path in paths.values())
    return paths


def _build_sdist(
    directory: pathlib.Path,
    filename: str,
    metadata_version: str,
    declarations: tuple[str, ...] = (),
    attached: tuple[str, ...] = (),
) -> pathlib.Path:
    """Write a small real sdist whose files keep their declared paths."""
    root = filename.removesuffix(".tar.gz")
    metadata_lines = [
        f"Metadata-Version: {metadata_version}",
        "Name: demo",
        f"Version: {root.rsplit('-', 1)[1]}",
        *(f"License-File: {declared}" for declared in declarations),
    ]
    metadata = ("\n".join(metadata_lines) + "\n\nA demo distribution.\n").encode()

    path = directory / filename
    with tarfile.open(path, "w:gz") as archive:

        def add(name: str, data: bytes) -> None:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))

        add(f"{root}/PKG-INFO", metadata)
        add(f"{root}/demo/__init__.py", b"")
        for relative in attached:
            add(f"{root}/{relative}", f"license contents for {relative}\n".encode())
    return path


def _metadata_of(path: pathlib.Path) -> bytes:
    with zipfile.ZipFile(path) as archive:
        members = [
            name for name in archive.namelist() if name.endswith(".dist-info/METADATA")
        ]
        assert len(members) == 1
        return archive.read(members[0])


def _all_members(
    paths: dict[str, pathlib.Path],
) -> dict[pathlib.Path, frozenset[str]]:
    """Pool every artifact's member names, keyed by artifact.

    This is the substitute for per-artifact matching that the acceptance test
    deliberately breaks: every artifact is checked as if it contained the union
    of all artifacts' files.
    """
    union: set[str] = set()
    for path in paths.values():
        if path.name.endswith(".whl"):
            with zipfile.ZipFile(path) as archive:
                union.update(archive.namelist())
        else:
            with tarfile.open(path, "r:*") as archive:
                union.update(archive.getnames())
    return dict.fromkeys(paths.values(), frozenset(union))


def _by_name(results: list[ArtifactResult]) -> dict[str, ArtifactResult]:
    return {result.path.name: result for result in results}


def test_packaging_parses_each_artifact_declarations(
    wheels: dict[str, pathlib.Path],
) -> None:
    """Declarations come from each artifact's own METADATA, not a shared list."""
    expected = {
        PASSING_WHEEL: ["LICENSE", "docs/LICENSE"],
        INCOMPLETE_WHEEL: ["LICENSE", "legal/LICENSE"],
        HISTORICAL_WHEEL: None,
        NEW_MISSING_WHEEL: ["NOTICE"],
        DUPLICATE_WHEEL: ["LICENSE", "LICENSE"],
    }

    for filename, license_files in expected.items():
        raw, unparsed = parse_email(_metadata_of(wheels[filename]))
        assert not unparsed
        assert raw.get("license_files") == license_files

        parsed = Metadata.from_email(_metadata_of(wheels[filename]))
        assert parsed.license_files == license_files

        artifact = load_artifact(wheels[filename])
        assert list(artifact.declarations) == (license_files or [])


def test_expected_locations_are_per_artifact(wheels: dict[str, pathlib.Path]) -> None:
    """Same basename at another relative path is a different expected object."""
    passing = check_artifact(wheels[PASSING_WHEEL])
    incomplete = check_artifact(wheels[INCOMPLETE_WHEEL])

    assert {file.declared: file.expected for file in passing.files} == {
        "LICENSE": ("demo-1.0.dist-info/licenses/LICENSE",),
        "docs/LICENSE": ("demo-1.0.dist-info/licenses/docs/LICENSE",),
    }
    assert all(file.ok for file in passing.files)

    # The incomplete wheel's own LICENSE declaration is checked against its
    # own archive; the same basename in the passing wheel must not fill it in.
    assert {
        file.declared: (file.expected, file.present) for file in incomplete.files
    } == {
        "LICENSE": (("demo-1.0.dist-info/licenses/LICENSE",), ()),
        "legal/LICENSE": (
            ("demo-1.0.dist-info/licenses/legal/LICENSE",),
            ("demo-1.0.dist-info/licenses/legal/LICENSE",),
        ),
    }


def test_release_results_are_per_artifact(wheels: dict[str, pathlib.Path]) -> None:
    """Every artifact gets its own release result."""
    results = _by_name(check_artifacts(wheels.values()))

    assert results[PASSING_WHEEL].status == "pass"
    assert results[PASSING_WHEEL].ok

    assert results[INCOMPLETE_WHEEL].status == "fail"
    assert not results[INCOMPLETE_WHEEL].ok

    # A missing field in old metadata is legally undeclared, even when the
    # archive happens to contain an unrelated license file.
    assert results[HISTORICAL_WHEEL].status == "undeclared"
    assert results[HISTORICAL_WHEEL].metadata_version == "2.3"
    assert results[HISTORICAL_WHEEL].ok

    # A 2.4 artifact that declares a file it does not ship is a failure;
    # this is a different result from the old, legally undeclared artifact.
    assert results[NEW_MISSING_WHEEL].status == "fail"
    assert results[NEW_MISSING_WHEEL].metadata_version == "2.4"
    assert not results[NEW_MISSING_WHEEL].ok
    assert (results[HISTORICAL_WHEEL].status, results[HISTORICAL_WHEEL].ok) != (
        results[NEW_MISSING_WHEEL].status,
        results[NEW_MISSING_WHEEL].ok,
    )

    assert results[DUPLICATE_WHEEL].status == "duplicate"
    assert results[DUPLICATE_WHEEL].duplicates == ("LICENSE",)
    assert not results[DUPLICATE_WHEEL].ok

    assert results[OLD_DECLARATION_WHEEL].status == "invalid"
    assert not results[OLD_DECLARATION_WHEEL].ok
    assert "license-file" in (results[OLD_DECLARATION_WHEEL].error or "")


def test_missing_declaration_does_not_borrow_other_artifact(
    wheels: dict[str, pathlib.Path],
) -> None:
    """The incomplete wheel fails on its own, despite the passing wheel's file."""
    passing = check_artifact(wheels[PASSING_WHEEL])
    incomplete = check_artifact(wheels[INCOMPLETE_WHEEL])

    assert passing.status == "pass"
    assert incomplete.status == "fail"
    missing = next(file for file in incomplete.files if file.declared == "LICENSE")
    assert missing.expected == ("demo-1.0.dist-info/licenses/LICENSE",)
    assert missing.present == ()
    assert not missing.ok


def test_duplicate_declaration_is_not_a_pass(wheels: dict[str, pathlib.Path]) -> None:
    """A repeated declaration is rejected instead of being silently deduplicated."""
    result = check_artifact(wheels[DUPLICATE_WHEEL])

    assert result.declarations == ("LICENSE", "LICENSE")
    assert result.duplicates == ("LICENSE",)
    assert result.status == "duplicate"
    assert not result.ok

    # Every distinct declaration is still resolvable; the duplicate is the
    # only reason the artifact is rejected.
    (file_result,) = result.files
    assert file_result.ok


def test_pooled_manifest_exposes_wrongly_passing_artifact(
    wheels: dict[str, pathlib.Path],
) -> None:
    """Pooling members across artifacts hides exactly the incomplete wheel."""
    per_artifact = _by_name(check_artifacts(wheels.values()))
    pooled = _by_name(
        check_artifacts(wheels.values(), members_by_path=_all_members(wheels))
    )

    assert per_artifact[INCOMPLETE_WHEEL].status == "fail"
    assert pooled[INCOMPLETE_WHEEL].status == "pass"

    wrongly_passing = sorted(
        name for name in per_artifact if pooled[name].ok and not per_artifact[name].ok
    )
    assert wrongly_passing == [INCOMPLETE_WHEEL], (
        "Pooled member lists must not change the verdict for artifacts that "
        f"ship their own declared license files; wrongly passed: {wrongly_passing}"
    )

    # Pooling does not hide the other independent outcomes.
    assert per_artifact[HISTORICAL_WHEEL].status == "undeclared"
    assert pooled[HISTORICAL_WHEEL].status == "undeclared"
    assert per_artifact[DUPLICATE_WHEEL].status == "duplicate"
    assert pooled[DUPLICATE_WHEEL].status == "duplicate"
    assert per_artifact[NEW_MISSING_WHEEL].status == "fail"
    assert pooled[NEW_MISSING_WHEEL].status == "fail"


def test_sdist_checks_declared_paths_under_its_root(tmp_path: pathlib.Path) -> None:
    """A same-source sdist is matched from its own PKG-INFO and members."""
    sdist = _build_sdist(
        tmp_path,
        "demo-1.0.tar.gz",
        "2.4",
        declarations=("LICENSE", "licenses/LICENSE"),
        attached=("LICENSE", "licenses/LICENSE"),
    )
    wheel = _build_wheel(
        tmp_path,
        PASSING_WHEEL,
        "2.4",
        declarations=("LICENSE",),
        attached=("LICENSE",),
    )

    sdist_result = check_artifact(sdist)
    assert sdist_result.metadata_version == "2.4"
    assert sdist_result.status == "pass"
    assert {file.declared: file.expected for file in sdist_result.files} == {
        "LICENSE": ("demo-1.0/LICENSE",),
        "licenses/LICENSE": ("demo-1.0/licenses/LICENSE",),
    }

    # The wheel's copy lives in <dist-info>/licenses/, so if the sdist were
    # missing its own file, the wheel must not fill it in.
    missing_sdist = _build_sdist(
        tmp_path,
        "demo-0.9.tar.gz",
        "2.4",
        declarations=("LICENSE",),
    )
    missing_result = check_artifact(missing_sdist)
    assert missing_result.status == "fail"
    still_missing = missing_result.files[0]
    assert still_missing.expected == ("demo-0.9/LICENSE",)
    assert not still_missing.ok
    assert check_artifact(wheel).status == "pass"


def test_cli_exit_status(wheels: dict[str, pathlib.Path]) -> None:
    """The script refuses a release containing the incomplete wheel."""
    assert main([str(wheels[PASSING_WHEEL]), str(wheels[HISTORICAL_WHEEL])]) == 0
    assert main([str(wheels[PASSING_WHEEL]), str(wheels[INCOMPLETE_WHEEL])]) == 1
