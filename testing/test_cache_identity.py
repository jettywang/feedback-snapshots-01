"""Tests for optional identity-bound caching of confirmed checklists.

The scenario is modelled on several services sharing one CI machine: a
checklist plugin caches the last confirmed coverage marker under a fixed
cache key. The new opt-in identity protocol binds that marker to the current
project root and to the configuration option that decides the result, so two
custom projects sharing one cache directory (and using the same key and the
same test name but different validation options) cannot accept each other's
markers. Ordinary plugins keep using the plain ``cache.get``/``cache.set``
API and their values are untouched by capability-scoped refreshes.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from _pytest.cacheprovider import CacheEntryStatus
from _pytest.cacheprovider import CacheIdentity
from _pytest.cacheprovider import CheckedCacheEntry
from _pytest.cacheprovider import IDENTITY_PROTOCOL
from _pytest.pytester import Pytester


pytest_plugins = ("pytester",)


CHECKLIST_KEY = "security/checklist-coverage"
ORDINARY_KEY = "ordinary-plugin/own-checklist"
LEGACY_KEY = "security/legacy-checklist"

# The same checklist plugin source is installed in both demo projects. Only
# the ini validation option differs between the projects.
CHECKLIST_CONFTEST = """\
from __future__ import annotations

import json
from pathlib import Path

import pytest

KEY = "security/checklist-coverage"
LOG = Path(__file__).resolve().parent / "checklist-verdict.log"


def pytest_addoption(parser):
    parser.addini(
        "checklist_verification",
        default="standard",
        help="Validation option that decides the checklist confirmation result.",
    )


def _record(line):
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(line + "\\n")


@pytest.fixture
def checklist_confirmation(pytestconfig):
    cache = pytestconfig.cache
    assert cache is not None
    mode = pytestconfig.getini("checklist_verification")
    identity = cache.identity_for({"checklist_verification": mode})
    entry = cache.read_checked(KEY, identity=identity)
    _record(
        json.dumps(
            {
                "project": Path(pytestconfig.rootpath).name,
                "mode": mode,
                "status": entry.status,
                "matched": entry.matched,
                "mismatches": entry.mismatches,
            },
            ensure_ascii=False,
        )
    )
    if entry.matched:
        return {"reused": True, "marker": entry.value}

    # The checklist is confirmed again under this project's validation option.
    marker = {
        "complete": True,
        "checklist_key": KEY,
        "validation_option": "checklist_verification",
        "mode": mode,
        "covered_tests": ["test_checklist_coverage"],
    }
    cache.write_checked(KEY, marker, identity=identity)
    return {"reused": False, "marker": marker}
"""

CHECKLIST_TEST = """\
def test_checklist_coverage(checklist_confirmation):
    marker = checklist_confirmation["marker"]
    assert marker["complete"] is True
    assert marker["covered_tests"] == ["test_checklist_coverage"]
"""

ORDINARY_CACHE_TEST = """\
def test_ordinary_plugin_reads_own_value(cache):
    # An ordinary/legacy plugin uses only the plain cache API: it reads its
    # own raw value with cache.get and never participates in the identity
    # protocol.
    own = cache.get("ordinary-plugin/own-checklist", None)
    if own is None:
        cache.set(
            "ordinary-plugin/own-checklist",
            {"plain": True, "consumer": "ordinary-plugin"},
        )
        own = cache.get("ordinary-plugin/own-checklist", None)
    assert own == {"plain": True, "consumer": "ordinary-plugin"}
"""


class TestIdentityCheckedCacheAPI:
    """In-process checks of the identity protocol's determinable outcomes."""

    @staticmethod
    def _cache(pytester: Pytester):
        pytester.makeini("[pytest]")
        config = pytester.parseconfigure()
        assert config.cache is not None
        return config, config.cache

    def test_new_format_roundtrip_matches_current_identity(
        self, pytester: Pytester
    ) -> None:
        _config, cache = self._cache(pytester)
        identity = cache.identity_for({"checklist_verification": "strict"})
        marker = {"complete": True, "mode": "strict"}

        returned = cache.write_checked(CHECKLIST_KEY, marker, identity=identity)
        assert returned == identity

        entry = cache.read_checked(CHECKLIST_KEY, identity=identity)
        assert isinstance(entry, CheckedCacheEntry)
        assert entry.status == CacheEntryStatus.MATCH
        assert entry.matched is True
        assert entry.value == marker
        assert entry.identity == identity

        raw = json.loads(cache._getvaluepath(CHECKLIST_KEY).read_text("UTF-8"))
        assert raw["protocol"] == IDENTITY_PROTOCOL
        assert raw["version"] == 1
        assert raw["payload"] == marker
        assert raw["identity"]["options"] == {
            "checklist_verification": "strict"
        }
        assert raw["fingerprint"] == identity.fingerprint()

    def test_fingerprint_is_order_independent(self) -> None:
        first = CacheIdentity(
            root="/srv/ci/project",
            config_file="/srv/ci/project/pytest.ini",
            options={"a": "1", "b": "2"},
        )
        second = CacheIdentity(
            root="/srv/ci/project",
            config_file="/srv/ci/project/pytest.ini",
            options={"b": "2", "a": "1"},
        )
        assert first.fingerprint() == second.fingerprint()

    def test_missing_entry_is_determinable(self, pytester: Pytester) -> None:
        _config, cache = self._cache(pytester)
        entry = cache.read_checked(
            "never/written", identity=cache.identity_for(), default="fallback"
        )
        assert entry.status == CacheEntryStatus.MISSING
        assert entry.matched is False
        assert entry.value == "fallback"

    @pytest.mark.parametrize(
        "contents",
        [
            b"{not valid json",
            json.dumps({"protocol": IDENTITY_PROTOCOL, "version": 1}).encode(),
            json.dumps(
                {
                    "protocol": IDENTITY_PROTOCOL,
                    "version": 1,
                    "identity": {"root": "/x", "config_file": None, "options": {}},
                    "fingerprint": "deadbeef",
                    "payload": {},
                }
            ).encode(),
            json.dumps(
                {
                    "protocol": IDENTITY_PROTOCOL,
                    "version": 99,
                    "identity": {"root": "/x", "config_file": None, "options": {}},
                    "fingerprint": "x",
                    "payload": {},
                }
            ).encode(),
        ],
    )
    def test_corrupt_entry_is_determinable(
        self, pytester: Pytester, contents: bytes
    ) -> None:
        _config, cache = self._cache(pytester)
        path = cache._getvaluepath(CHECKLIST_KEY)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents)

        entry = cache.read_checked(CHECKLIST_KEY, identity=cache.identity_for())
        assert entry.status == CacheEntryStatus.CORRUPT
        assert entry.matched is False
        assert entry.value is None
        assert entry.detail

    def test_legacy_identityless_entry_is_determinable(
        self, pytester: Pytester
    ) -> None:
        _config, cache = self._cache(pytester)

        # A historical checklist value written by the old plugin via plain set
        # can be a dict, a list of items, or a bare scalar: all are valid
        # raw cache values without an identity envelope.
        legacy_marker = {"confirmed": True, "checklist": ["test_a", "test_b"]}
        cache.set(CHECKLIST_KEY, legacy_marker)
        entry = cache.read_checked(CHECKLIST_KEY, identity=cache.identity_for())
        assert entry.status == CacheEntryStatus.LEGACY
        assert entry.matched is False
        assert entry.value == legacy_marker

        cache.set(CHECKLIST_KEY, ["test_a", "test_b"])
        entry = cache.read_checked(CHECKLIST_KEY, identity=cache.identity_for())
        assert entry.status == CacheEntryStatus.LEGACY
        assert entry.value == ["test_a", "test_b"]

        cache.set(CHECKLIST_KEY, True)
        entry = cache.read_checked(CHECKLIST_KEY, identity=cache.identity_for())
        assert entry.status == CacheEntryStatus.LEGACY
        assert entry.value is True

    def test_mismatch_reports_root_config_and_options(
        self, pytester: Pytester
    ) -> None:
        _config, cache = self._cache(pytester)
        project_a = CacheIdentity(
            root="/srv/ci/services/project-a",
            config_file="/srv/ci/services/project-a/pytest.ini",
            options={"checklist_verification": "strict"},
        )
        project_b = CacheIdentity(
            root="/srv/ci/services/project-b",
            config_file="/srv/ci/services/project-b/pytest.ini",
            options={"checklist_verification": "advisory"},
        )
        cache.write_checked(CHECKLIST_KEY, {"complete": True}, identity=project_a)

        entry = cache.read_checked(CHECKLIST_KEY, identity=project_b)
        assert entry.status == CacheEntryStatus.MISMATCH
        assert entry.matched is False
        assert entry.value == {"complete": True}
        assert entry.mismatches is not None
        assert entry.mismatches["root"] == {
            "stored": "/srv/ci/services/project-a",
            "current": "/srv/ci/services/project-b",
        }
        assert entry.mismatches["config_file"] == {
            "stored": "/srv/ci/services/project-a/pytest.ini",
            "current": "/srv/ci/services/project-b/pytest.ini",
        }
        assert entry.mismatches["options"] == {
            "checklist_verification": {"stored": "strict", "current": "advisory"}
        }

        # Same root/config but a different validation option still mismatches.
        same_root_other_mode = CacheIdentity(
            root=project_a.root,
            config_file=project_a.config_file,
            options={"checklist_verification": "advisory"},
        )
        entry = cache.read_checked(CHECKLIST_KEY, identity=same_root_other_mode)
        assert entry.status == CacheEntryStatus.MISMATCH
        assert set(entry.mismatches) == {"options"}

        # Rebuilding the same identity from its mapping still matches.
        entry = cache.read_checked(
            CHECKLIST_KEY, identity=CacheIdentity(**project_a.to_dict())
        )
        assert entry.status == CacheEntryStatus.MATCH

    def test_plain_cache_get_still_reads_own_raw_values(
        self, pytester: Pytester
    ) -> None:
        _config, cache = self._cache(pytester)
        cache.set(ORDINARY_KEY, {"answer": 42})
        cache.write_checked(
            CHECKLIST_KEY, {"complete": True}, identity=cache.identity_for()
        )

        # The ordinary plugin's own value is read exactly as before.
        assert cache.get(ORDINARY_KEY, {}) == {"answer": 42}
        # The plain API returns the raw envelope for the identity key too; the
        # identity interpretation is exclusively opt-in via read_checked.
        raw = cache.get(CHECKLIST_KEY, None)
        assert isinstance(raw, dict)
        assert raw["protocol"] == IDENTITY_PROTOCOL

    def test_refresh_scan_only_removes_capability_entries(
        self, pytester: Pytester
    ) -> None:
        _config, cache = self._cache(pytester)
        identity = cache.identity_for({"checklist_verification": "strict"})

        cache.write_checked(
            "security/checklist-a", {"complete": True}, identity=identity
        )
        cache.write_checked(
            "security/checklist-b", {"complete": True}, identity=identity
        )
        cache.write_checked("other/capability", {"complete": True}, identity=identity)
        # Ordinary/legacy consumers use raw values, including under the same
        # key prefix, and a corrupted file cannot be classified as capability.
        cache.set(LEGACY_KEY, {"old_format": True})
        cache.set(ORDINARY_KEY, {"plain": True})
        corrupt_path = cache._getvaluepath("security/corrupt")
        corrupt_path.parent.mkdir(parents=True, exist_ok=True)
        corrupt_path.write_bytes(b"{broken json")

        removed = cache.refresh_identity_entries()
        assert sorted(removed) == [
            "other/capability",
            "security/checklist-a",
            "security/checklist-b",
        ]
        assert not cache._getvaluepath("security/checklist-a").exists()
        assert not cache._getvaluepath("security/checklist-b").exists()
        assert not cache._getvaluepath("other/capability").exists()
        # Everything that does not speak the identity protocol survives.
        assert cache._getvaluepath(LEGACY_KEY).exists()
        assert cache._getvaluepath(ORDINARY_KEY).exists()
        assert corrupt_path.exists()
        assert cache.get(LEGACY_KEY, None) == {"old_format": True}
        assert cache.get(ORDINARY_KEY, None) == {"plain": True}

        # Prefix-scoped refresh only touches the requested plugin namespace.
        cache.write_checked(
            "security/checklist-c", {"complete": True}, identity=identity
        )
        cache.write_checked("other/capability", {"complete": True}, identity=identity)
        assert cache.refresh_identity_entries(prefix="security/") == [
            "security/checklist-c"
        ]
        assert cache._getvaluepath("other/capability").exists()

        # Single-key refresh refuses to delete a legacy raw entry.
        assert cache.refresh_checked(LEGACY_KEY) is False
        assert cache._getvaluepath(LEGACY_KEY).exists()
        # A recognized envelope at a single key is removed.
        assert cache.refresh_checked("other/capability") is True
        assert not cache._getvaluepath("other/capability").exists()
        assert cache.refresh_checked("does/not/exist") is False


class TestSharedDirectoryTwoProjects:
    """End-to-end acceptance scenario from the task.

    Two customized projects live under one shared directory and point at the
    same cache location. The checklist plugin uses the same cache key and the
    same test name in both, but each project configures a different
    validation option (``checklist_verification``).
    """

    def _build_projects(self, pytester: Pytester) -> tuple[Path, Path, Path, Path]:
        base = pytester.path / "shared-ci"
        shared_cache = base / "shared-cache"
        project_a = base / "project_a"
        project_b = base / "project_b"
        project_a.mkdir(parents=True)
        project_b.mkdir(parents=True)
        shared_cache.mkdir(parents=True)

        cache_dir = str(shared_cache.resolve())
        (project_a / "pytest.ini").write_text(
            f"[pytest]\ncache_dir = {cache_dir}\n"
            "checklist_verification = strict\n",
            encoding="UTF-8",
        )
        (project_b / "pytest.ini").write_text(
            f"[pytest]\ncache_dir = {cache_dir}\n"
            "checklist_verification = advisory\n",
            encoding="UTF-8",
        )
        (project_a / "conftest.py").write_text(CHECKLIST_CONFTEST, encoding="UTF-8")
        (project_b / "conftest.py").write_text(CHECKLIST_CONFTEST, encoding="UTF-8")
        (project_a / "test_checklist_coverage.py").write_text(
            CHECKLIST_TEST, encoding="UTF-8"
        )
        (project_b / "test_checklist_coverage.py").write_text(
            CHECKLIST_TEST, encoding="UTF-8"
        )
        (project_a / "test_ordinary_cache.py").write_text(
            ORDINARY_CACHE_TEST, encoding="UTF-8"
        )
        return project_a, project_b, shared_cache, base

    @staticmethod
    def _verdicts(project: Path) -> list[dict]:
        log = project / "checklist-verdict.log"
        lines = log.read_text("UTF-8").splitlines()
        return [json.loads(line) for line in lines if line]

    def test_shared_cache_same_key_same_test_different_options(
        self, pytester: Pytester
    ) -> None:
        project_a, project_b, shared_cache, _base = self._build_projects(pytester)
        ini_a = project_a / "pytest.ini"
        ini_b = project_b / "pytest.ini"
        common_args = ["-p", "no:hypothesispytest"]

        # Project A: first run has no marker -> confirms; second run reuses
        # the identity-matched marker.
        result_a1 = pytester.runpytest(
            "-c", str(ini_a), str(project_a), *common_args, "-v"
        )
        result_a1.assert_outcomes(passed=2)
        result_a2 = pytester.runpytest(
            "-c", str(ini_a), str(project_a), *common_args, "-v"
        )
        result_a2.assert_outcomes(passed=2)

        # Project B shares the cache directory and uses the identical key and
        # test name, but its validation option differs: A's marker must be
        # rejected as a mismatch and B confirms its own checklist. A second
        # B run then matches B's own binding.
        result_b1 = pytester.runpytest(
            "-c", str(ini_b), str(project_b), *common_args, "-v"
        )
        result_b1.assert_outcomes(passed=1)
        result_b2 = pytester.runpytest(
            "-c", str(ini_b), str(project_b), *common_args, "-v"
        )
        result_b2.assert_outcomes(passed=1)

        verdicts_a = self._verdicts(project_a)
        verdicts_b = self._verdicts(project_b)
        assert [entry["status"] for entry in verdicts_a] == [
            CacheEntryStatus.MISSING,
            CacheEntryStatus.MATCH,
        ]
        assert [entry["status"] for entry in verdicts_b] == [
            CacheEntryStatus.MISMATCH,
            CacheEntryStatus.MATCH,
        ]

        mismatch = verdicts_b[0]
        assert mismatch["mode"] == "advisory"
        assert mismatch["mismatches"]["root"]["current"] == str(project_b.resolve())
        assert mismatch["mismatches"]["root"]["stored"] == str(project_a.resolve())
        assert mismatch["mismatches"]["config_file"]["current"] == str(ini_b.resolve())
        assert mismatch["mismatches"]["options"] == {
            "checklist_verification": {"stored": "strict", "current": "advisory"}
        }

        # The shared cache file now holds B's new-format envelope, bound to
        # B's root and advisory option.
        envelope_path = shared_cache / "v" / CHECKLIST_KEY
        envelope = json.loads(envelope_path.read_text("UTF-8"))
        assert envelope["protocol"] == IDENTITY_PROTOCOL
        assert envelope["identity"]["root"] == str(project_b.resolve())
        assert envelope["identity"]["config_file"] == str(ini_b.resolve())
        assert envelope["identity"]["options"] == {
            "checklist_verification": "advisory"
        }
        assert envelope["payload"]["mode"] == "advisory"

        # The ordinary plugin's raw value, read with cache.get by its own
        # test, is present in the shared cache and was never wrapped.
        ordinary_path = shared_cache / "v" / ORDINARY_KEY
        assert json.loads(ordinary_path.read_text("UTF-8")) == {
            "plain": True,
            "consumer": "ordinary-plugin",
        }

        # Scoped refresh driven through the real Cache bound to the shared
        # location: only identity-protocol entries under the namespace go.
        config = pytester.parseconfigure("-c", str(ini_a))
        cache = config.cache
        assert cache is not None
        cache.set(LEGACY_KEY, {"history": True})
        removed = cache.refresh_identity_entries(prefix="security/")
        assert removed == [CHECKLIST_KEY]
        assert not envelope_path.exists()
        assert ordinary_path.exists()
        assert (shared_cache / "v" / LEGACY_KEY).exists()
        assert cache.get(ORDINARY_KEY, None) == {
            "plain": True,
            "consumer": "ordinary-plugin",
        }

        # After the refresh, project A no longer finds a usable marker and
        # re-confirms on its next run; the ordinary plugin still reads its
        # own value and both tests pass.
        result_a3 = pytester.runpytest(
            "-c", str(ini_a), str(project_a), *common_args, "-v"
        )
        result_a3.assert_outcomes(passed=2)
        verdicts_a = self._verdicts(project_a)
        assert [entry["status"] for entry in verdicts_a] == [
            CacheEntryStatus.MISSING,
            CacheEntryStatus.MATCH,
            CacheEntryStatus.MISSING,
        ]
