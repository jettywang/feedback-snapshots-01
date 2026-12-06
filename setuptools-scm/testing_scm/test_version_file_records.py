"""Tests for the build-scoped version-file delivery record.

The ledger makes version-file ownership explicit per build phase and target:
inference writes into the source tree, build_py stages into the build
library, and packaging reconciliation marks a record delivered only once the
bytes are observed in a wheel or a strict editable auxiliary tree.

The subprocess tests drive ``setuptools.build_meta`` directly so they run in
the minimal feedback environment (no ``build``/``pip`` required).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import zipfile

from pathlib import Path

import pytest

from vcs_versioning.test_api import WorkDir

from setuptools_scm._integration.version_files import PHASE_BUILD_PY
from setuptools_scm._integration.version_files import PHASE_INFERENCE
from setuptools_scm._integration.version_files import STATUS_DELIVERED
from setuptools_scm._integration.version_files import STATUS_WRITTEN
from setuptools_scm._integration.version_files import VersionFileLedger
from setuptools_scm._integration.version_files import reconcile_editable_delivery
from setuptools_scm._integration.version_files import reconcile_wheel_delivery


def test_ledger_records_and_mirrors_json_sink(tmp_path: Path) -> None:
    sink = tmp_path / "nested" / "ledger.json"
    ledger = VersionFileLedger(sink_path=sink)

    record = ledger.record(
        config_entry="write_to",
        phase=PHASE_INFERENCE,
        destination="source-tree",
        build_target="unknown",
        requested_path="src/pkg/_version.py",
        resolved_path=tmp_path / "src" / "pkg" / "_version.py",
        version="0.9.0",
    )

    assert record.record_id == "vf-0001"
    assert record.status == STATUS_WRITTEN
    assert sink.is_file()

    mirrored = json.loads(sink.read_text(encoding="utf-8"))
    assert mirrored["record_count"] == 1
    assert mirrored["records"][0]["config_entry"] == "write_to"
    assert mirrored["records"][0]["phase"] == PHASE_INFERENCE

    ledger.mark_delivered(
        record, delivery="wheel", artifact_member="pkg/_version.py"
    )
    assert record.status == STATUS_DELIVERED
    assert record.delivery == "wheel"
    assert json.loads(sink.read_text())["records"][0]["status"] == STATUS_DELIVERED


def test_ledger_sink_env_is_used_when_no_path_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sink = tmp_path / "env-ledger.json"
    monkeypatch.setenv("SETUPTOOLS_SCM_VERSION_FILE_RECORD", str(sink))
    ledger = VersionFileLedger()
    ledger.record(
        config_entry="version_file",
        phase=PHASE_BUILD_PY,
        destination="build-lib",
        build_target="wheel",
        requested_path="pkg/_version.py",
        resolved_path=tmp_path / "_version.py",
        version="1.0.0",
    )
    assert sink.is_file()
    assert json.loads(sink.read_text())["record_count"] == 1


def test_reconcile_wheel_marks_only_matching_members(tmp_path: Path) -> None:
    wheel_path = tmp_path / "pkg-1.0.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel_path, "w") as wheel:
        wheel.writestr("pkg/__init__.py", "")
        wheel.writestr("pkg/_version.py", "__version__ = '1.0.0'\n")
        wheel.writestr("pkg-1.0.0.dist-info/METADATA", "")

    ledger = VersionFileLedger()
    delivered_record = ledger.record(
        config_entry="version_file",
        phase=PHASE_BUILD_PY,
        destination="build-lib",
        build_target="wheel",
        requested_path="src/pkg/_version.py",
        resolved_path=tmp_path / "build" / "lib" / "pkg" / "_version.py",
        version="1.0.0",
        relative_path="pkg/_version.py",
    )
    missing_record = ledger.record(
        config_entry="version_file",
        phase=PHASE_BUILD_PY,
        destination="build-lib",
        build_target="wheel",
        requested_path="src/other/_version.py",
        resolved_path=tmp_path / "build" / "lib" / "other" / "_version.py",
        version="1.0.0",
        relative_path="other/_version.py",
    )
    inference_record = ledger.record(
        config_entry="version_file",
        phase=PHASE_INFERENCE,
        destination="source-tree",
        build_target="unknown",
        requested_path="src/pkg/_version.py",
        resolved_path=tmp_path / "src" / "pkg" / "_version.py",
        version="1.0.0",
    )

    updated = reconcile_wheel_delivery(ledger, wheel_path)

    assert [r.record_id for r in updated] == [delivered_record.record_id]
    assert delivered_record.status == STATUS_DELIVERED
    assert delivered_record.delivery == "wheel"
    assert delivered_record.artifact_member == "pkg/_version.py"
    assert missing_record.status == STATUS_WRITTEN
    assert inference_record.status == STATUS_WRITTEN


def test_reconcile_editable_aux_is_strict_only(tmp_path: Path) -> None:
    import hashlib

    aux_dir = tmp_path / "proj" / "build" / "__editable__.pkg-1.0.0-py3-none-any"
    version_file = aux_dir / "pkg" / "_version.py"
    version_file.parent.mkdir(parents=True)
    content = b"__version__ = '1.0.0'\n"
    version_file.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()

    def build_ledger() -> VersionFileLedger:
        ledger = VersionFileLedger()
        ledger.record(
            config_entry="version_file",
            phase=PHASE_BUILD_PY,
            destination="build-lib",
            build_target="editable-strict",
            requested_path="src/pkg/_version.py",
            resolved_path=tmp_path / "temp-build-lib" / "pkg" / "_version.py",
            version="1.0.0",
            relative_path="pkg/_version.py",
            content_sha256=digest,
        )
        return ledger

    strict_ledger = build_ledger()
    updated = reconcile_editable_delivery(
        strict_ledger, wheel_path=None, project_dir=tmp_path / "proj", mode="strict"
    )
    assert len(updated) == 1
    record = strict_ledger.records[0]
    assert record.status == STATUS_DELIVERED
    assert record.delivery == "editable-aux"
    assert record.delivered_path == str(version_file.resolve())

    # A compat build sharing the tree must not claim the strict aux copy.
    compat_ledger = build_ledger()
    updated = reconcile_editable_delivery(
        compat_ledger, wheel_path=None, project_dir=tmp_path / "proj", mode="compat"
    )
    assert updated == []
    assert compat_ledger.records[0].status == STATUS_WRITTEN


PYPROJECT_SRC = textwrap.dedent("""\
    [build-system]
    requires = ["setuptools>=64", "setuptools-scm"]
    build-backend = "setuptools.build_meta"

    [project]
    name = "record-pkg"
    dynamic = ["version"]

    [tool.setuptools.packages.find]
    where = ["src"]

    [tool.setuptools_scm]
    version_file = "src/record_pkg/_version.py"
""")

INIT_PY = "from ._version import __version__\n"

BUILD_WHEEL_CODE = textwrap.dedent("""\
    from setuptools.build_meta import build_wheel

    name = build_wheel("dist-records")
    print("BUILD_WHEEL_OK", name)
""")

FAIL_SETUP_PY = textwrap.dedent("""\
    import os
    from pathlib import Path

    from setuptools import setup
    from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel


    class _FailAfterStaging(_bdist_wheel):
        def run(self):
            self.run_command("build_py")
            build_py = self.distribution.get_command_obj("build_py")
            staged = Path(build_py.build_lib) / "fail_pkg" / "_version.py"
            raise RuntimeError("VF_RECORD_TEST_FAILURE staged=%s" % staged)


    setup(
        name="fail-pkg",
        cmdclass={"bdist_wheel": _FailAfterStaging}
        if os.environ.get("VF_RECORD_TEST_FAIL") == "1"
        else {},
    )
""")

FAIL_PYPROJECT = textwrap.dedent("""\
    [build-system]
    requires = ["setuptools>=64", "setuptools-scm"]
    build-backend = "setuptools.build_meta"

    [project]
    name = "fail-pkg"
    dynamic = ["version"]

    [tool.setuptools.packages.find]
    where = ["src"]

    [tool.setuptools_scm]
    version_file = "src/fail_pkg/_version.py"
""")


def _subprocess_build(
    wd: WorkDir, code: str, env_extra: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, **env_extra}
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(wd.cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


@pytest.mark.issue(1252)
def test_wheel_build_ledger_records_source_and_wheel_delivery(
    wd: WorkDir, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    wd.setup_git(monkeypatch)
    wd.write("pyproject.toml", PYPROJECT_SRC)
    wd.write("src/record_pkg/__init__.py", INIT_PY)
    wd.add_and_commit()
    wd.create_tag("v1.2.3")

    sink = tmp_path / "wheel-ledger.json"
    result = _subprocess_build(
        wd,
        BUILD_WHEEL_CODE,
        {"SETUPTOOLS_SCM_VERSION_FILE_RECORD": str(sink)},
    )
    assert result.returncode == 0, result.stderr

    wheels = list((wd.cwd / "dist-records").glob("*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0]) as archive:
        member = "record_pkg/_version.py"
        assert member in archive.namelist()
        assert "1.2.3" in archive.read(member).decode()

    assert sink.is_file()
    ledger = json.loads(sink.read_text(encoding="utf-8"))
    inference = [r for r in ledger["records"] if r["phase"] == PHASE_INFERENCE]
    build_py_records = [r for r in ledger["records"] if r["phase"] == PHASE_BUILD_PY]

    assert len(inference) == 1
    assert inference[0]["config_entry"] == "version_file"
    assert inference[0]["destination"] == "source-tree"
    assert inference[0]["status"] == STATUS_WRITTEN
    assert inference[0]["version"] == "1.2.3"
    assert Path(inference[0]["resolved_path"]).is_file()

    assert len(build_py_records) == 1
    staged = build_py_records[0]
    assert staged["destination"] == "build-lib"
    assert staged["build_target"] == "wheel"
    assert staged["relative_path"] == "record_pkg/_version.py"
    assert staged["status"] == STATUS_DELIVERED
    assert staged["delivery"] == "wheel"
    assert staged["artifact_member"] == "record_pkg/_version.py"


@pytest.mark.issue(1252)
def test_failed_build_after_staging_keeps_record_undelivered(
    wd: WorkDir, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    wd.setup_git(monkeypatch)
    wd.write("pyproject.toml", FAIL_PYPROJECT)
    wd.write("setup.py", FAIL_SETUP_PY)
    wd.write("src/fail_pkg/__init__.py", INIT_PY.replace("record_pkg", "fail_pkg"))
    wd.add_and_commit()
    wd.create_tag("v9.9.9")

    sink = tmp_path / "fail-ledger.json"
    result = _subprocess_build(
        wd,
        BUILD_WHEEL_CODE.replace("dist-records", "dist-fail"),
        {
            "SETUPTOOLS_SCM_VERSION_FILE_RECORD": str(sink),
            "SETUPTOOLS_SCM_WRITE_TO_SOURCE": "0",
            "VF_RECORD_TEST_FAIL": "1",
        },
    )

    assert result.returncode != 0
    assert "VF_RECORD_TEST_FAILURE" in result.stderr

    # The build_py phase wrote the file into the staging build library...
    staged = wd.cwd / "build" / "lib" / "fail_pkg" / "_version.py"
    assert staged.is_file()
    assert "9.9.9" in staged.read_text(encoding="utf-8")

    # ...but no wheel was produced and the source tree never got the file.
    assert list((wd.cwd / "dist-fail").glob("*.whl")) == []
    assert not (wd.cwd / "src" / "fail_pkg" / "_version.py").exists()

    ledger = json.loads(sink.read_text(encoding="utf-8"))
    phases = [(r["phase"], r["config_entry"]) for r in ledger["records"]]
    assert phases == [(PHASE_BUILD_PY, "version_file")]
    record = ledger["records"][0]
    assert record["version"] == "9.9.9"
    assert record["status"] == STATUS_WRITTEN
    assert record["delivery"] is None
    assert record["artifact_member"] is None
