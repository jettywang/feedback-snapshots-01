"""End-to-end regression tests for reproducible bytecode compilation.

The release scenario exercised here: a wheel with source files routed to
both ``purelib`` and ``platlib`` is installed into two different staging
``destdir`` roots on two release machines, with deliberately different
source mtimes, and bytecode is generated at two optimization levels. With
``SchemeDictionaryDestination(reproducible_bytecode=True)`` the artifacts
read back from disk must be identical for matching modules and levels, must
embed the deployment scheme paths (never the staging roots), and a change
to one source item must invalidate only that item's bytecode. The default
installation path and the RECORD contract keep working unchanged.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import marshal
import os
import struct
import subprocess
import sys
import textwrap
import zipfile
from dataclasses import dataclass
from pathlib import Path

import pytest
from installer import install
from installer.destinations import SchemeDictionaryDestination
from installer.records import RecordEntry
from installer.sources import WheelFile

LEVELS: tuple[int, ...] = (0, 1)
WHEEL_FILENAME = "repdemo-1.0.0-py3-none-any.whl"

PURE_INIT_SOURCE = textwrap.dedent('''\
    """The repdemo package, installed into the purelib scheme."""

    PACKAGE = "repdemo"
''')

PURE_MODULE_V1 = textwrap.dedent('''\
    """A purelib module.

    The assertion below is optimized away at optimization level 1, so the
    level 0 and level 1 artifacts observably differ.
    """

    PURE_VALUE = "pure-v1"

    def pure_label() -> str:
        assert PURE_VALUE == "pure-v1"
        return PURE_VALUE
''')

PURE_MODULE_V2 = textwrap.dedent('''\
    """A purelib module, with one source item changed."""

    PURE_VALUE = "pure-v2-changed"

    def pure_label() -> str:
        assert PURE_VALUE == "pure-v2-changed"
        return PURE_VALUE
''')

PLAT_INIT_SOURCE = textwrap.dedent('''\
    """The platpkg package, installed into the platlib scheme."""

    PACKAGE = "platpkg"
''')

PLAT_MODULE_SOURCE = textwrap.dedent('''\
    """A platlib module."""

    PLAT_VALUE = "plat-v1"

    def plat_label() -> str:
        return PLAT_VALUE
''')

# (scheme, path within that scheme) for every compiled .py file in the wheel.
MODULES: tuple[tuple[str, str], ...] = (
    ("purelib", "repdemo/__init__.py"),
    ("purelib", "repdemo/puremod.py"),
    ("platlib", "platpkg/__init__.py"),
    ("platlib", "platpkg/platmod.py"),
)


def _record_row(archive_path: str, data: bytes) -> str:
    digest = (
        base64.urlsafe_b64encode(hashlib.sha256(data).digest())
        .decode("ascii")
        .rstrip("=")
    )
    return f"{archive_path},sha256={digest},{len(data)}\n"


def build_repro_wheel(path: Path, *, pure_module: str = PURE_MODULE_V1) -> Path:
    """Build the small purelib+platlib wheel used by the scenario."""
    dist_info = "repdemo-1.0.0.dist-info"
    data_dir = "repdemo-1.0.0.data"
    files: dict[str, bytes] = {
        "repdemo/__init__.py": PURE_INIT_SOURCE.encode("utf-8"),
        "repdemo/puremod.py": pure_module.encode("utf-8"),
        f"{data_dir}/platlib/platpkg/__init__.py": PLAT_INIT_SOURCE.encode("utf-8"),
        f"{data_dir}/platlib/platpkg/platmod.py": PLAT_MODULE_SOURCE.encode("utf-8"),
        f"{dist_info}/WHEEL": textwrap.dedent("""\
            Wheel-Version: 1.0
            Generator: test_reproducible_bytecode
            Root-Is-Purelib: true
            Tag: py3-none-any
        """).encode("utf-8"),
        f"{dist_info}/METADATA": textwrap.dedent("""\
            Metadata-Version: 2.1
            Name: repdemo
            Version: 1.0.0
            Summary: Reproducible bytecode fixture
        """).encode("utf-8"),
    }

    record = "".join(_record_row(name, data) for name, data in files.items())
    record += f"{dist_info}/RECORD,,\n"
    files[f"{dist_info}/RECORD"] = record.encode("utf-8")

    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return path


@dataclass(frozen=True)
class SchemeLayout:
    """Shared deployment scheme paths (the formal directories)."""

    root: Path
    purelib: Path
    platlib: Path

    def scheme_dict(self) -> dict[str, str]:
        return {
            "purelib": str(self.purelib),
            "platlib": str(self.platlib),
            "headers": str(self.root / "include"),
            "scripts": str(self.root / "bin"),
            "data": str(self.root / "share"),
        }


def make_layout(tmp_path: Path) -> SchemeLayout:
    formal_root = tmp_path / "formal-deploy"
    return SchemeLayout(
        root=formal_root,
        purelib=formal_root / "lib" / "python3.12" / "site-packages",
        platlib=formal_root / "lib" / "python3.12" / "plat-packages",
    )


def install_fixture(
    wheel: Path,
    layout: SchemeLayout,
    destdir: Path,
    *,
    reproducible_bytecode: bool = True,
    levels: tuple[int, ...] = LEVELS,
) -> SchemeDictionaryDestination:
    destination = SchemeDictionaryDestination(
        scheme_dict=layout.scheme_dict(),
        interpreter=sys.executable,
        script_kind="posix",
        bytecode_optimization_levels=tuple(levels),
        destdir=str(destdir),
        reproducible_bytecode=reproducible_bytecode,
    )
    with WheelFile.open(wheel) as source:
        install(source=source, destination=destination, additional_metadata={})
    return destination


def staged_scheme_dir(destination: SchemeDictionaryDestination, scheme: str) -> Path:
    """Real on-disk directory for a scheme, honoring the destination destdir."""
    return Path(destination._path_with_destdir(scheme, ""))


def pyc_path(
    destination: SchemeDictionaryDestination,
    scheme: str,
    relative: str,
    level: int,
) -> Path:
    staged_source = staged_scheme_dir(destination, scheme) / relative
    optimization = "" if level == 0 else str(level)
    return Path(
        importlib.util.cache_from_source(str(staged_source), optimization=optimization)
    )


@dataclass(frozen=True)
class PycReading:
    digest: str
    flags: int
    embedded_filename: str


def read_pyc(path: Path) -> PycReading:
    data = path.read_bytes()
    assert data[:4] == importlib.util.MAGIC_NUMBER, f"bad pyc magic in {path}"
    flags = struct.unpack("<I", data[4:8])[0]
    code_object = marshal.loads(data[16:])
    return PycReading(
        digest=hashlib.sha256(data).hexdigest(),
        flags=flags,
        embedded_filename=code_object.co_filename,
    )


IMPORT_PROBE = textwrap.dedent("""\
    import importlib
    import sys

    for module_name in sys.argv[1:]:
        module = importlib.import_module(module_name)
        value = getattr(module, "PURE_VALUE", None)
        if value is None:
            value = getattr(module, "PLAT_VALUE", None)
        print(f"{module_name}|{value}|{module.__file__}")
""")


def import_probe(
    site_dirs: list[Path], modules: list[str]
) -> dict[str, tuple[str, str]]:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = os.pathsep.join(
        str(directory) for directory in site_dirs
    )
    completed = subprocess.run(
        [sys.executable, "-c", IMPORT_PROBE, *modules],
        capture_output=True,
        text=True,
        env=environment,
        check=True,
    )
    result: dict[str, tuple[str, str]] = {}
    for line in completed.stdout.strip().splitlines():
        module_name, value, module_file = line.split("|", 2)
        result[module_name] = (value, module_file)
    return result


def staged_site_dirs(destination: SchemeDictionaryDestination) -> list[Path]:
    return [
        staged_scheme_dir(destination, "purelib"),
        staged_scheme_dir(destination, "platlib"),
    ]


def test_reproducible_flag_defaults_to_disabled() -> None:
    destination = SchemeDictionaryDestination(
        scheme_dict={"purelib": "/tmp/unused"},
        interpreter=sys.executable,
        script_kind="posix",
    )
    assert destination.reproducible_bytecode is False


def test_two_staging_roots_same_source_and_times_produce_equal_bytecode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    wheel = build_repro_wheel(tmp_path / "machine-a" / WHEEL_FILENAME)
    layout = make_layout(tmp_path)
    root_a = tmp_path / "stage-root-a"
    root_b = tmp_path / "stage-root-b"

    destination_a = install_fixture(wheel, layout, root_a)
    destination_b = install_fixture(wheel, layout, root_b)

    # The two release machines record different source mtimes. Touch the
    # staged sources and compile again through the destination itself, so the
    # mtime contrast is exercised against the real compilation entry point.
    mtime_a = 1_700_000_000
    mtime_b = 1_750_000_000
    for destination, mtime in ((destination_a, mtime_a), (destination_b, mtime_b)):
        for scheme, relative in MODULES:
            source = staged_scheme_dir(destination, scheme) / relative
            os.utime(source, (mtime, mtime))
        for scheme, relative in MODULES:
            destination._compile_bytecode(scheme, RecordEntry(relative, None, None))

    for scheme, relative in MODULES:
        formal_source = str(Path(layout.scheme_dict()[scheme]) / relative)
        for level in LEVELS:
            pyc_a = pyc_path(destination_a, scheme, relative, level)
            pyc_b = pyc_path(destination_b, scheme, relative, level)
            assert pyc_a.is_file(), f"missing {pyc_a}"
            assert pyc_b.is_file(), f"missing {pyc_b}"

            reading_a = read_pyc(pyc_a)
            reading_b = read_pyc(pyc_b)

            # Content criterion: identical artifact bytes across roots.
            assert pyc_a.read_bytes() == pyc_b.read_bytes()
            assert reading_a.digest == reading_b.digest

            # Hash-based invalidation (source content, not mtime).
            assert reading_a.flags & 0b1 == 0b1
            assert reading_b.flags & 0b1 == 0b1

            # Embedded location is the formal deployment scheme path.
            assert reading_a.embedded_filename == formal_source
            assert reading_b.embedded_filename == formal_source
            assert str(root_a) not in reading_a.embedded_filename
            assert str(root_b) not in reading_b.embedded_filename
            assert "stage-root-a" not in reading_b.embedded_filename
            assert "stage-root-b" not in reading_a.embedded_filename

    # Optimization level participates in the artifact: the assert-bearing
    # module compiles differently at level 0 and level 1.
    pure_level_0 = pyc_path(destination_a, "purelib", "repdemo/puremod.py", 0)
    pure_level_1 = pyc_path(destination_a, "purelib", "repdemo/puremod.py", 1)
    assert pure_level_0.read_bytes() != pure_level_1.read_bytes()

    # Import behaviour from the actual staged trees.
    imported_a = import_probe(
        staged_site_dirs(destination_a),
        ["repdemo.puremod", "platpkg.platmod"],
    )
    imported_b = import_probe(
        staged_site_dirs(destination_b),
        ["repdemo.puremod", "platpkg.platmod"],
    )
    assert imported_a["repdemo.puremod"][0] == "pure-v1"
    assert imported_a["platpkg.platmod"][0] == "plat-v1"
    assert imported_b["repdemo.puremod"][0] == "pure-v1"
    assert imported_b["platpkg.platmod"][0] == "plat-v1"
    assert Path(imported_a["repdemo.puremod"][1]).is_relative_to(root_a)
    assert Path(imported_b["platpkg.platmod"][1]).is_relative_to(root_b)


@pytest.mark.parametrize("levels", [(1, 2), (2,)])
def test_reproducible_mode_supports_other_optimization_levels(
    tmp_path: Path, levels: tuple[int, ...]
) -> None:
    wheel = build_repro_wheel(tmp_path / "wheels" / WHEEL_FILENAME)
    layout = make_layout(tmp_path)
    root_a = tmp_path / "root-a"
    root_b = tmp_path / "root-b"
    destination_a = install_fixture(wheel, layout, root_a, levels=levels)
    destination_b = install_fixture(wheel, layout, root_b, levels=levels)

    for scheme, relative in MODULES:
        for level in levels:
            pyc_a = pyc_path(destination_a, scheme, relative, level)
            pyc_b = pyc_path(destination_b, scheme, relative, level)
            assert pyc_a.is_file() and pyc_b.is_file()
            assert pyc_a.read_bytes() == pyc_b.read_bytes()
            assert read_pyc(pyc_a).embedded_filename == str(
                Path(layout.scheme_dict()[scheme]) / relative
            )


def test_changing_one_source_item_changes_only_that_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    wheel_v1 = build_repro_wheel(tmp_path / "v1" / WHEEL_FILENAME)
    wheel_v2 = build_repro_wheel(
        tmp_path / "v2" / WHEEL_FILENAME, pure_module=PURE_MODULE_V2
    )
    layout = make_layout(tmp_path)
    root_v1 = tmp_path / "stage-v1"
    root_v2 = tmp_path / "stage-v2"

    destination_v1 = install_fixture(wheel_v1, layout, root_v1)
    destination_v2 = install_fixture(wheel_v2, layout, root_v2)

    changed_item = ("purelib", "repdemo/puremod.py")
    for scheme, relative in MODULES:
        for level in LEVELS:
            pyc_v1 = pyc_path(destination_v1, scheme, relative, level)
            pyc_v2 = pyc_path(destination_v2, scheme, relative, level)
            if (scheme, relative) == changed_item:
                assert pyc_v1.read_bytes() != pyc_v2.read_bytes()
            else:
                assert pyc_v1.read_bytes() == pyc_v2.read_bytes()

    imported_v2 = import_probe(
        staged_site_dirs(destination_v2),
        ["repdemo.puremod", "platpkg.platmod"],
    )
    assert imported_v2["repdemo.puremod"][0] == "pure-v2-changed"
    assert imported_v2["platpkg.platmod"][0] == "plat-v1"

    # Invalidation criterion at import time: mutate one installed source in
    # place (no recompilation) and a fresh interpreter must reject the stale
    # checked-hash pyc and compile the new source.
    changed_source = (
        staged_scheme_dir(destination_v1, "purelib") / "repdemo" / "puremod.py"
    )
    changed_source.write_text(PURE_MODULE_V2, encoding="utf-8")
    reimported = import_probe(staged_site_dirs(destination_v1), ["repdemo.puremod"])
    assert reimported["repdemo.puremod"][0] == "pure-v2-changed"


def test_default_install_keeps_timestamp_bytecode_and_record_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    wheel = build_repro_wheel(tmp_path / "wheel" / WHEEL_FILENAME)
    layout = make_layout(tmp_path)
    staging = tmp_path / "default-stage"

    destination = install_fixture(wheel, layout, staging, reproducible_bytecode=False)
    assert destination.reproducible_bytecode is False

    # Default compilation keeps timestamp-based headers.
    for scheme, relative in MODULES:
        for level in LEVELS:
            pyc = pyc_path(destination, scheme, relative, level)
            reading = read_pyc(pyc)
            assert reading.flags & 0b1 == 0b0
            assert reading.embedded_filename == str(
                Path(layout.scheme_dict()[scheme]) / relative
            )

    # RECORD is the installation contract: it lists source payloads only and
    # never the generated bytecode.
    record_files = list(staging.rglob("RECORD"))
    assert len(record_files) == 1
    record_text = record_files[0].read_text(encoding="utf-8")
    assert ".pyc" not in record_text
    assert "repdemo/puremod.py" in record_text
    assert "platpkg/platmod.py" in record_text
    assert "repdemo-1.0.0.dist-info/RECORD," in record_text

    # A plain install without destdir writes directly into the scheme
    # directories; imports and embedded paths follow the real locations.
    plain_root = tmp_path / "plain"
    plain_layout = SchemeLayout(
        root=plain_root,
        purelib=plain_root / "site-packages",
        platlib=plain_root / "plat-packages",
    )
    plain_destination = SchemeDictionaryDestination(
        scheme_dict=plain_layout.scheme_dict(),
        interpreter=sys.executable,
        script_kind="posix",
        bytecode_optimization_levels=LEVELS,
    )
    with WheelFile.open(wheel) as source:
        install(source=source, destination=plain_destination, additional_metadata={})

    plain_pure_source = plain_layout.purelib / "repdemo" / "puremod.py"
    assert plain_pure_source.is_file()
    plain_pyc = Path(
        importlib.util.cache_from_source(str(plain_pure_source), optimization="")
    )
    assert plain_pyc.is_file()
    assert read_pyc(plain_pyc).embedded_filename == str(plain_pure_source)
    imported = import_probe(
        [plain_layout.purelib, plain_layout.platlib],
        ["repdemo.puremod", "platpkg.platmod"],
    )
    assert imported["repdemo.puremod"][0] == "pure-v1"
    assert Path(imported["repdemo.puremod"][1]) == plain_pure_source


def test_reproducible_without_destdir_writes_hash_pyc_in_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    wheel = build_repro_wheel(tmp_path / "wheel" / WHEEL_FILENAME)
    site_packages = tmp_path / "site-packages"
    destination = SchemeDictionaryDestination(
        scheme_dict={
            "purelib": str(site_packages),
            "platlib": str(tmp_path / "plat-packages"),
            "headers": str(tmp_path / "include"),
            "scripts": str(tmp_path / "bin"),
            "data": str(tmp_path / "share"),
        },
        interpreter=sys.executable,
        script_kind="posix",
        bytecode_optimization_levels=LEVELS,
        reproducible_bytecode=True,
    )
    with WheelFile.open(wheel) as source:
        install(source=source, destination=destination, additional_metadata={})

    pure_source = site_packages / "repdemo" / "puremod.py"
    for level in LEVELS:
        optimization = "" if level == 0 else str(level)
        pyc = Path(
            importlib.util.cache_from_source(
                str(pure_source), optimization=optimization
            )
        )
        reading = read_pyc(pyc)
        assert reading.flags & 0b1 == 0b1
        assert reading.embedded_filename == str(pure_source)

    imported = import_probe([site_packages], ["repdemo.puremod"])
    assert imported["repdemo.puremod"][0] == "pure-v1"
    assert Path(imported["repdemo.puremod"][1]) == pure_source


def test_cli_reproducible_bytecode_flag(tmp_path: Path) -> None:
    from installer.__main__ import _main

    wheel = build_repro_wheel(tmp_path / "cli" / WHEEL_FILENAME)
    destdir = tmp_path / "cli-stage"
    _main(
        [str(wheel), "-d", str(destdir), "--reproducible-bytecode"],
        "python -m installer",
    )

    pycs = list(destdir.rglob("*.pyc"))
    assert pycs, "expected bytecode to be generated"
    for pyc in pycs:
        reading = read_pyc(pyc)
        assert reading.flags & 0b1 == 0b1
        assert str(destdir) not in reading.embedded_filename

    # The flag is opt-in: combining it with --no-compile-bytecode yields no
    # bytecode at all.
    no_pyc_dest = tmp_path / "cli-no-pyc"
    _main(
        [
            str(wheel),
            "-d",
            str(no_pyc_dest),
            "--reproducible-bytecode",
            "--no-compile-bytecode",
        ],
        "python -m installer",
    )
    assert list(no_pyc_dest.rglob("*.pyc")) == []
