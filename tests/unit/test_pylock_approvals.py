import copy
import json

import pytest

from pipenv.utils import pylock as pylock_module
from pipenv.utils.pylock import PylockFile
from pipenv.utils.pylock_approvals import (
    PENDING_APPROVAL_KEY,
    ApprovalLedger,
    ApprovalStatus,
    build_ledger_from_lockfile,
    reconcile_ledger,
)

INTERNAL_URL = "https://internal.example/simple"
PYPI_URL = "https://pypi.org/simple"
INTERNAL_HASH = "1" * 64
PUBLIC_HASH = "2" * 64
LEGACY_HASH = "3" * 64


def _fake_files(name, index_url, hashes, source=None):
    """Deterministic stand-in for the Simple API: one wheel per requested hash."""
    return [
        {
            "name": f"{name}-1.0-py3-none-any.whl",
            "url": f"{index_url.rstrip('/')}/pkg/{name}-1.0-py3-none-any.whl",
            "hashes": {"sha256": value[7:]},
        }
        for value in hashes
    ]


@pytest.fixture(autouse=True)
def stub_simple_api(monkeypatch):
    monkeypatch.setattr(
        pylock_module, "_files_for_lockfile_hashes", _fake_files
    )


def _write_lockfile(tmp_path, default, develop):
    lockfile = {
        "_meta": {
            "sources": [
                {"name": "internal", "url": INTERNAL_URL, "verify_ssl": True},
                {"name": "pypi", "url": PYPI_URL, "verify_ssl": True},
            ],
            "requires": {},
        },
        "default": default,
        "develop": develop,
    }
    path = tmp_path / "Pipfile.lock"
    path.write_text(json.dumps(lockfile))
    return path


def _export(tmp_path, default, develop, approved):
    path = _write_lockfile(tmp_path, default, develop)
    pylock = PylockFile.from_lockfile(path, approved_packages=approved)
    pylock.write()
    return PylockFile.from_path(pylock.path)


def _resolution(report, name):
    return next(item for item in report if item["name"] == name)


def test_same_name_version_two_sources_keep_their_identity(tmp_path):
    # Two test artifacts share a name+version shape but come from different
    # indexes; the approval must remember which source each one belongs to.
    loaded = _export(
        tmp_path,
        default={
            "widget": {
                "version": "==1.0",
                "index": "internal",
                "hashes": [f"sha256:{INTERNAL_HASH}"],
            }
        },
        develop={
            "widget": {
                "version": "==1.0",
                "index": "pypi",
                "hashes": [f"sha256:{PUBLIC_HASH}"],
            }
        },
        approved=["widget"],
    )
    approvals = loaded.data["tool"]["pipenv"]["approvals"]
    sources = {item["index-name"]: item for item in approvals}
    assert set(sources) == {"internal", "pypi"}
    assert sources["internal"]["hashes"] == [f"sha256:{INTERNAL_HASH}"]
    assert sources["pypi"]["hashes"] == [f"sha256:{PUBLIC_HASH}"]
    assert all(item["explicit-source"] for item in approvals)


def test_explicit_source_approval_is_retained_on_round_trip(tmp_path):
    loaded = _export(
        tmp_path,
        default={
            "widget": {
                "version": "==1.0",
                "index": "internal",
                "hashes": [f"sha256:{INTERNAL_HASH}"],
            }
        },
        develop={},
        approved=["widget"],
    )
    resolution = _resolution(loaded.approval_report(), "widget")
    assert resolution["status"] == ApprovalStatus.RETAINED.value
    assert loaded.blocked_approval_names() == set()

    converted = loaded.convert_to_pipenv_lockfile()
    entry = converted["default"]["widget"]
    assert PENDING_APPROVAL_KEY not in entry
    assert entry["hashes"] == [f"sha256:{INTERNAL_HASH}"]


def test_historical_entry_without_source_is_pending(tmp_path):
    # A historical lock entry carries only a version and a hash, so it is
    # still readable but its approval cannot be restored automatically.
    loaded = _export(
        tmp_path,
        default={},
        develop={
            "legacylib": {
                "version": "==4.0",
                "hashes": [f"sha256:{LEGACY_HASH}"],
            }
        },
        approved=["legacylib"],
    )
    resolution = _resolution(loaded.approval_report(), "legacylib")
    assert resolution["status"] == ApprovalStatus.PENDING.value
    assert "manual confirmation" in resolution["reason"]
    assert loaded.blocked_approval_names() == {"legacylib"}

    converted = loaded.convert_to_pipenv_lockfile()
    entry = converted["develop"]["legacylib"]
    assert PENDING_APPROVAL_KEY in entry
    # The version and hash remain readable even though the approval is pending.
    assert entry["version"] == "==4.0"
    assert entry["hashes"] == [f"sha256:{LEGACY_HASH}"]


def test_enforce_approvals_false_omits_pending_marker(tmp_path):
    loaded = _export(
        tmp_path,
        default={},
        develop={
            "legacylib": {
                "version": "==4.0",
                "hashes": [f"sha256:{LEGACY_HASH}"],
            }
        },
        approved=["legacylib"],
    )
    converted = loaded.convert_to_pipenv_lockfile(enforce_approvals=False)
    assert PENDING_APPROVAL_KEY not in converted["develop"]["legacylib"]


def test_changed_index_is_a_source_mismatch(tmp_path):
    path = _write_lockfile(
        tmp_path,
        default={
            "widget": {
                "version": "==1.0",
                "index": "internal",
                "hashes": [f"sha256:{INTERNAL_HASH}"],
            }
        },
        develop={},
    )
    pylock = PylockFile.from_lockfile(path, approved_packages=["widget"])
    tampered = copy.deepcopy(pylock.data)
    tampered["packages"][0]["index"] = "https://evil.example/simple/"
    ledger = ApprovalLedger.from_tool_table(
        tampered["tool"]["pipenv"]["approvals"]
    )
    reconcile_ledger(ledger, tampered["packages"])
    resolution = ledger.resolutions[0]
    assert resolution.status == ApprovalStatus.SOURCE_MISMATCH
    assert "approved index" in resolution.reason
    assert ledger.blocked_names == {"widget"}


def test_changed_hash_is_a_source_mismatch(tmp_path):
    path = _write_lockfile(
        tmp_path,
        default={
            "widget": {
                "version": "==1.0",
                "index": "internal",
                "hashes": [f"sha256:{INTERNAL_HASH}"],
            }
        },
        develop={},
    )
    pylock = PylockFile.from_lockfile(path, approved_packages=["widget"])
    tampered = copy.deepcopy(pylock.data)
    tampered["packages"][0]["wheels"][0]["hashes"]["sha256"] = "f" * 64
    ledger = ApprovalLedger.from_tool_table(
        tampered["tool"]["pipenv"]["approvals"]
    )
    reconcile_ledger(ledger, tampered["packages"])
    assert ledger.resolutions[0].status == ApprovalStatus.SOURCE_MISMATCH
    assert "hashes not present" in ledger.resolutions[0].reason


def test_round_trip_reports_every_outcome_with_default_and_dev(tmp_path):
    loaded = _export(
        tmp_path,
        default={
            "widget": {
                "version": "==1.0",
                "index": "internal",
                "hashes": [f"sha256:{INTERNAL_HASH}"],
            }
        },
        develop={
            "gadget": {
                "version": "==2.0",
                "index": "pypi",
                "hashes": [f"sha256:{PUBLIC_HASH}"],
            },
            "legacylib": {
                "version": "==4.0",
                "hashes": [f"sha256:{LEGACY_HASH}"],
            },
        },
        approved=["widget", "gadget", "legacylib"],
    )
    by_name = {item["name"]: item for item in loaded.approval_report()}
    assert by_name["widget"]["status"] == ApprovalStatus.RETAINED.value
    assert by_name["gadget"]["status"] == ApprovalStatus.RETAINED.value
    assert by_name["legacylib"]["status"] == ApprovalStatus.PENDING.value

    converted = loaded.convert_to_pipenv_lockfile()
    assert PENDING_APPROVAL_KEY not in converted["default"]["widget"]
    assert PENDING_APPROVAL_KEY not in converted["develop"]["gadget"]
    assert PENDING_APPROVAL_KEY in converted["develop"]["legacylib"]


def test_sync_gate_rejects_pending_and_mismatched(tmp_path):
    from pipenv.routines.install import _check_pylock_approvals
    from pipenv import exceptions

    loaded = _export(
        tmp_path,
        default={
            "widget": {
                "version": "==1.0",
                "index": "internal",
                "hashes": [f"sha256:{INTERNAL_HASH}"],
            }
        },
        develop={
            "legacylib": {
                "version": "==4.0",
                "hashes": [f"sha256:{LEGACY_HASH}"],
            }
        },
        approved=["widget", "legacylib"],
    )

    class FakeLockfile:
        pylock_location = str(loaded.path)

    class FakeProject:
        lockfile = FakeLockfile()

    with pytest.raises(exceptions.PipenvException) as excinfo:
        _check_pylock_approvals(FakeProject(), ["packages", "dev-packages"])
    assert "legacylib" in str(excinfo.value)
    assert "widget" not in str(excinfo.value)


def test_sync_gate_allows_when_all_approvals_retained(tmp_path):
    from pipenv.routines.install import _check_pylock_approvals

    loaded = _export(
        tmp_path,
        default={
            "widget": {
                "version": "==1.0",
                "index": "internal",
                "hashes": [f"sha256:{INTERNAL_HASH}"],
            }
        },
        develop={
            "gadget": {
                "version": "==2.0",
                "index": "pypi",
                "hashes": [f"sha256:{PUBLIC_HASH}"],
            }
        },
        approved=["widget", "gadget"],
    )

    class FakeLockfile:
        pylock_location = str(loaded.path)

    class FakeProject:
        lockfile = FakeLockfile()

    # Should not raise: every approval is retained.
    _check_pylock_approvals(FakeProject(), ["packages", "dev-packages"])


def test_non_approved_packages_are_left_untouched(tmp_path):
    loaded = _export(
        tmp_path,
        default={
            "plain": {
                "version": "==1.0",
                "index": "pypi",
                "hashes": [f"sha256:{PUBLIC_HASH}"],
            }
        },
        develop={},
        approved=[],
    )
    assert loaded.approval_report() == []
    assert loaded.blocked_approval_names() == set()
    converted = loaded.convert_to_pipenv_lockfile()
    assert PENDING_APPROVAL_KEY not in converted["default"]["plain"]


def test_build_ledger_flags_missing_explicit_source():
    lockfile = {
        "_meta": {"sources": [{"name": "internal", "url": INTERNAL_URL}]},
        "default": {
            "explicit": {
                "version": "==1.0",
                "index": "internal",
                "hashes": [f"sha256:{INTERNAL_HASH}"],
            },
            "implicit": {"version": "==2.0", "hashes": [f"sha256:{PUBLIC_HASH}"]},
        },
        "develop": {},
    }
    ledger = build_ledger_from_lockfile(
        lockfile, ["explicit", "implicit"]
    )
    by_name = {record.name: record for record in ledger.records}
    assert by_name["explicit"].explicit_source is True
    assert by_name["explicit"].index_name == "internal"
    assert by_name["implicit"].explicit_source is False
    assert by_name["implicit"].index_url == INTERNAL_URL + "/"
