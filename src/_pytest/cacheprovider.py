# mypy: allow-untyped-defs
"""Implementation of the cache provider."""

# This plugin was not named "cache" to avoid conflicts with the external
# pytest-cache version.
from __future__ import annotations

from collections.abc import Generator
from collections.abc import Iterable
from collections.abc import Mapping
import dataclasses
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import final

from .config.findpaths import canonical_cache_binding
from .pathlib import resolve_from_str
from .pathlib import rm_rf
from .reports import CollectReport
from _pytest import nodes
from _pytest._io import TerminalWriter
from _pytest.config import Config
from _pytest.config import ExitCode
from _pytest.config import hookimpl
from _pytest.config.argparsing import Parser
from _pytest.deprecated import check_ispytest
from _pytest.fixtures import fixture
from _pytest.fixtures import FixtureRequest
from _pytest.main import Session
from _pytest.nodeid import NodeId
from _pytest.nodes import Directory
from _pytest.nodes import File
from _pytest.reports import TestReport


CACHEDIR_FILES: dict[str, bytes] = {
    "README.md": b"""\
# pytest cache directory #

This directory contains data from the pytest's cache plugin,
which provides the `--lf` and `--ff` options, as well as the `cache` fixture.

**Do not** commit this to version control.

See [the docs](https://docs.pytest.org/en/stable/how-to/cache.html) for more information.
""",
    ".gitignore": b"# Created by pytest automatically.\n*\n",
    "CACHEDIR.TAG": b"""\
Signature: 8a477f597d28d172789f06886806bc55
# This file is a cache directory tag created by pytest.
# For information about cache directory tags, see:
#	https://bford.info/cachedir/spec.html
""",
}


def _make_cachedir(target: Path) -> None:
    """Create the pytest cache directory atomically with supporting files.

    Creates a temporary directory with README.md, .gitignore, and CACHEDIR.TAG,
    then atomically renames it to the target location. If another process wins
    the race, the temporary directory is cleaned up.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix="pytest-cache-files-", dir=target.parent))
    try:
        # Reset permissions to the default, see #12308.
        # Note: there's no way to get the current umask atomically, eek.
        umask = os.umask(0o022)
        os.umask(umask)
        path.chmod(0o777 - umask)

        for name, content in CACHEDIR_FILES.items():
            path.joinpath(name).write_bytes(content)

        path.rename(target)
    except OSError as e:
        # If 2 concurrent pytests both race to the rename, the loser
        # gets "Directory not empty" from the rename. In this case,
        # everything is handled so just continue after cleanup.
        # On Windows, the error is a FileExistsError which translates to EEXIST.
        if e.errno not in (errno.ENOTEMPTY, errno.EEXIST):
            raise
    finally:
        shutil.rmtree(path, ignore_errors=True)


#: Protocol marker for cache entries that carry an explicit project/config
#: identity binding. Ordinary plugins keep writing raw JSON values through
#: :meth:`Cache.set` and never emit this marker.
IDENTITY_PROTOCOL = "pytest-cache-identity"

#: Version of the identity envelope format written by this version of pytest.
IDENTITY_FORMAT_VERSION = 1


class CacheEntryStatus:
    """Determinable outcomes of reading an identity-checked cache entry.

    The status lets a checklist plugin decide, without guessing, whether a
    cached confirmation may be reused:

    * ``MATCH`` -- a new-format envelope whose project root and
      result-determining configuration all match the current session.
    * ``MISSING`` -- no entry exists at the key.
    * ``CORRUPT`` -- the entry cannot be read/parsed, or its identity
      envelope is malformed or tampered with.
    * ``LEGACY`` -- a valid raw value written by an older plugin that had
      no identity binding (a historical entry).
    * ``MISMATCH`` -- a new-format envelope bound to a different project
      root and/or a different result-determining configuration.
    """

    MATCH = "match"
    MISSING = "missing"
    CORRUPT = "corrupt"
    LEGACY = "legacy"
    MISMATCH = "mismatch"


@final
@dataclasses.dataclass(frozen=True)
class CacheIdentity:
    """The identity a checklist marker is bound to.

    ``root`` is the canonical current project root (``config.rootpath``),
    ``config_file`` is the canonical configuration file pytest discovered or
    was given (``config.inipath``), and ``options`` holds the
    consumer-declared configuration values that decide the cached result
    (for example a validation mode).
    """

    root: str
    config_file: str | None
    options: dict[str, object]

    @classmethod
    def from_config(
        cls, config: Config, options: Mapping[str, object] | None = None
    ) -> CacheIdentity:
        """Build the current identity from a pytest ``Config``.

        :param options:
            The configuration values that determine the cached result, as
            ``{ini-or-option-name: value}``. Only these result-determining
            values need to be supplied; the project root and config file are
            always bound automatically.
        """
        binding = canonical_cache_binding(config.rootpath, config.inipath, options)
        return cls(
            root=binding["root"],
            config_file=binding["config_file"],
            options=dict(binding["options"]),
        )

    def to_dict(self) -> dict[str, object]:
        """Return the JSON-serializable canonical binding mapping."""
        options = dict(sorted(self.options.items(), key=lambda item: str(item[0])))
        return {
            "root": self.root,
            "config_file": self.config_file,
            "options": options,
        }

    def fingerprint(self) -> str:
        """Return a stable SHA-256 fingerprint of this identity."""
        blob = json.dumps(
            self.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()


@final
@dataclasses.dataclass
class CheckedCacheEntry:
    """Result of :meth:`Cache.read_checked`.

    Use :attr:`matched` to decide whether the cached payload may be trusted
    and reused. For non-matching outcomes, ``status`` gives the
    determinable reason and ``detail``/``mismatches`` provide diagnostics.
    """

    status: str
    value: object = None
    identity: CacheIdentity | None = None
    current_identity: CacheIdentity | None = None
    detail: str | None = None
    mismatches: dict[str, object] | None = None

    @property
    def matched(self) -> bool:
        """Whether the entry is a new-format record bound to the current identity."""
        return self.status == CacheEntryStatus.MATCH


_MISSING: object = object()


def _identity_diff(
    stored: CacheIdentity, current: CacheIdentity
) -> dict[str, object]:
    """Return the components in which two identities differ (empty if equal)."""
    diff: dict[str, object] = {}
    if stored.root != current.root:
        diff["root"] = {"stored": stored.root, "current": current.root}
    if stored.config_file != current.config_file:
        diff["config_file"] = {
            "stored": stored.config_file,
            "current": current.config_file,
        }
    option_changes: dict[str, object] = {}
    for name in sorted(set(stored.options) | set(current.options)):
        stored_value = stored.options.get(name, _MISSING)
        current_value = current.options.get(name, _MISSING)
        if stored_value != current_value:
            option_changes[name] = {
                "stored": None if stored_value is _MISSING else stored_value,
                "current": None if current_value is _MISSING else current_value,
            }
    if option_changes:
        diff["options"] = option_changes
    return diff


def _parse_identity_envelope(
    data: object,
) -> tuple[CacheIdentity | None, object, str | None]:
    """Validate a parsed identity envelope.

    Returns ``(identity, payload, error)``. A non-envelope value is handled
    by the caller (it is a legacy/raw entry); here ``error`` describes a
    recognized-but-invalid envelope.
    """
    assert isinstance(data, dict)
    identity_data = data.get("identity")
    if not isinstance(identity_data, dict):
        return None, None, "identity envelope is missing its identity object"
    root = identity_data.get("root")
    if not isinstance(root, str) or not root:
        return None, None, "identity envelope has no valid project root"
    config_file = identity_data.get("config_file")
    if config_file is not None and not isinstance(config_file, str):
        return None, None, "identity envelope has an invalid config file path"
    options_data = identity_data.get("options", {})
    if not isinstance(options_data, dict) or not all(
        isinstance(name, str) for name in options_data
    ):
        return None, None, "identity envelope has invalid options"
    fingerprint = data.get("fingerprint")
    if not isinstance(fingerprint, str) or not fingerprint:
        return None, None, "identity envelope is missing its fingerprint"
    if "payload" not in data:
        return None, None, "identity envelope is missing its payload"

    identity = CacheIdentity(
        root=root,
        config_file=config_file,
        options=dict(options_data),
    )
    if identity.fingerprint() != fingerprint:
        return None, None, "identity fingerprint does not match the identity binding"
    return identity, data["payload"], None


def _is_identity_envelope_data(data: object) -> bool:
    """Whether parsed JSON looks like an identity-protocol envelope."""
    return (
        isinstance(data, dict)
        and data.get("protocol") == IDENTITY_PROTOCOL
    )


@final
@dataclasses.dataclass
class Cache:
    """Instance of the `cache` fixture."""

    _cachedir: Path = dataclasses.field(repr=False)
    _config: Config = dataclasses.field(repr=False)

    # Sub-directory under cache-dir for directories created by `mkdir()`.
    _CACHE_PREFIX_DIRS = "d"

    # Sub-directory under cache-dir for values created by `set()`.
    _CACHE_PREFIX_VALUES = "v"

    def __init__(
        self, cachedir: Path, config: Config, *, _ispytest: bool = False
    ) -> None:
        check_ispytest(_ispytest)
        self._cachedir = cachedir
        self._config = config

    @classmethod
    def for_config(cls, config: Config, *, _ispytest: bool = False) -> Cache:
        """Create the Cache instance for a Config.

        :meta private:
        """
        check_ispytest(_ispytest)
        cachedir = cls.cache_dir_from_config(config, _ispytest=True)
        if config.getoption("cacheclear") and cachedir.is_dir():
            cls.clear_cache(cachedir, _ispytest=True)
        return cls(cachedir, config, _ispytest=True)

    @classmethod
    def clear_cache(cls, cachedir: Path, _ispytest: bool = False) -> None:
        """Clear the sub-directories used to hold cached directories and values.

        :meta private:
        """
        check_ispytest(_ispytest)
        for prefix in (cls._CACHE_PREFIX_DIRS, cls._CACHE_PREFIX_VALUES):
            d = cachedir / prefix
            if d.is_dir():
                rm_rf(d)

    @staticmethod
    def cache_dir_from_config(config: Config, *, _ispytest: bool = False) -> Path:
        """Get the path to the cache directory for a Config.

        :meta private:
        """
        check_ispytest(_ispytest)
        return resolve_from_str(config.getini("cache_dir"), config.rootpath)

    def warn(self, fmt: str, *, _ispytest: bool = False, **args: object) -> None:
        """Issue a cache warning.

        :meta private:
        """
        check_ispytest(_ispytest)
        import warnings

        from _pytest.warning_types import PytestCacheWarning

        warnings.warn(
            PytestCacheWarning(fmt.format(**args) if args else fmt),
            self._config.hook,
            stacklevel=3,
        )

    def _mkdir(self, path: Path) -> None:
        self._ensure_cache_dir_and_supporting_files()
        path.mkdir(exist_ok=True, parents=True)

    @staticmethod
    def _join_within(base: Path, name: str) -> Path:
        """Join ``name`` onto ``base``, keeping the result inside ``base``.

        ``joinpath()`` lets an absolute or drive-qualified ``name`` replace
        ``base`` outright, and keeps ``..`` segments verbatim. Normalizing
        lexically and re-checking containment rejects both, while still
        allowing a ``..`` that cancels out within ``base``.
        """
        path = Path(os.path.normpath(base.joinpath(name)))
        if not path.is_relative_to(base):
            raise ValueError(f"{name!r} is not allowed to escape the cache directory")
        return path

    def mkdir(self, name: str) -> Path:
        """Return a directory path object with the given name.

        If the directory does not yet exist, it will be created. You can use
        it to manage files to e.g. store/retrieve database dumps across test
        sessions.

        .. versionadded:: 7.0

        :param name:
            Must be a string not containing a ``/`` separator.
            Make sure the name contains your plugin or application
            identifiers to prevent clashes with other cache users.
        """
        if len(Path(name).parts) > 1:
            raise ValueError("name is not allowed to contain path separators")
        res = self._join_within(self._cachedir / self._CACHE_PREFIX_DIRS, name)
        self._mkdir(res)
        return res

    def _getvaluepath(self, key: str) -> Path:
        return self._join_within(self._cachedir / self._CACHE_PREFIX_VALUES, key)

    def get(self, key: str, default):
        """Return the cached value for the given key.

        If no value was yet cached or the value cannot be read, the specified
        default is returned.

        :param key:
            Must be a ``/`` separated value that does not resolve outside
            the cache directory. Usually the first
            name is the name of your plugin or your application.
        :param default:
            The value to return in case of a cache-miss or invalid cache value.
        """
        path = self._getvaluepath(key)
        try:
            with path.open("r", encoding="UTF-8") as f:
                return json.load(f)
        except (ValueError, OSError):
            return default

    def set(self, key: str, value: object) -> None:
        """Save value for the given key.

        :param key:
            Must be a ``/`` separated value that does not resolve outside
            the cache directory. Usually the first
            name is the name of your plugin or your application.
        :param value:
            Must be of any combination of basic python types,
            including nested types like lists of dictionaries.
        """
        path = self._getvaluepath(key)
        try:
            self._mkdir(path.parent)
        except OSError as exc:
            self.warn(
                f"could not create cache path {path}: {exc}",
                _ispytest=True,
            )
            return
        data = json.dumps(value, ensure_ascii=False, indent=2)
        try:
            path.write_text(data, encoding="UTF-8")
        except OSError as exc:
            self.warn(
                f"cache could not write path {path}: {exc}",
                _ispytest=True,
            )

    def identity_for(
        self, options: Mapping[str, object] | None = None
    ) -> CacheIdentity:
        """Build the identity binding for the current project and config.

        :param options:
            The configuration values that determine the result of the
            checklist this cache entry belongs to (for example a validation
            mode read from an ini option). The project root and config file
            are bound automatically from the running ``Config``.
        """
        return CacheIdentity.from_config(self._config, options)

    def read_checked(
        self,
        key: str,
        *,
        identity: CacheIdentity | None = None,
        options: Mapping[str, object] | None = None,
        default: object = None,
    ) -> CheckedCacheEntry:
        """Read an identity-bound cache entry and verify its identity.

        This is the opt-in counterpart of :meth:`get` for checklist markers
        that must only be reused when they were produced by the same project
        root and the same result-determining configuration.

        The returned :class:`CheckedCacheEntry` always carries a
        :attr:`CheckedCacheEntry.status` that is one of
        :class:`CacheEntryStatus`; this method never raises for a missing,
        corrupted, legacy or mismatched entry.

        :param key:
            Cache key, using the same ``/`` separated conventions as
            :meth:`get`.
        :param identity:
            The identity to compare against. If omitted, the current
            project/config identity is built from ``options``.
        :param options:
            Result-determining configuration values used to build the current
            identity when ``identity`` is not given.
        :param default:
            Value used as ``CheckedCacheEntry.value`` for ``missing`` and
            ``corrupt`` outcomes.
        """
        current = identity if identity is not None else self.identity_for(options)
        path = self._getvaluepath(key)

        try:
            text = path.read_text(encoding="UTF-8")
        except FileNotFoundError:
            return CheckedCacheEntry(
                CacheEntryStatus.MISSING,
                value=default,
                current_identity=current,
            )
        except OSError as exc:
            return CheckedCacheEntry(
                CacheEntryStatus.CORRUPT,
                value=default,
                current_identity=current,
                detail=f"cannot read cache entry {key!r}: {exc}",
            )

        try:
            data = json.loads(text)
        except ValueError as exc:
            return CheckedCacheEntry(
                CacheEntryStatus.CORRUPT,
                value=default,
                current_identity=current,
                detail=f"cache entry {key!r} is not valid JSON: {exc}",
            )

        if not _is_identity_envelope_data(data):
            # Valid JSON but no identity protocol: a historical value written
            # by an ordinary plugin through Cache.set, before identity
            # checking existed. It is deterministically legacy and must not
            # be accepted as a verified new-format marker.
            return CheckedCacheEntry(
                CacheEntryStatus.LEGACY,
                value=data,
                current_identity=current,
                detail=(
                    f"cache entry {key!r} has no identity envelope; "
                    "it was written without identity checking"
                ),
            )

        if data.get("version") != IDENTITY_FORMAT_VERSION:
            return CheckedCacheEntry(
                CacheEntryStatus.CORRUPT,
                value=default,
                current_identity=current,
                detail=(
                    f"cache entry {key!r} uses unsupported identity format "
                    f"version {data.get('version')!r}"
                ),
            )

        stored_identity, payload, error = _parse_identity_envelope(data)
        if error is not None or stored_identity is None:
            return CheckedCacheEntry(
                CacheEntryStatus.CORRUPT,
                value=default,
                current_identity=current,
                detail=f"cache entry {key!r} is a malformed identity envelope: {error}",
            )

        mismatches = _identity_diff(stored_identity, current)
        if mismatches:
            return CheckedCacheEntry(
                CacheEntryStatus.MISMATCH,
                value=payload,
                identity=stored_identity,
                current_identity=current,
                detail=(
                    f"cache entry {key!r} is bound to a different project "
                    "root or result-determining configuration"
                ),
                mismatches=mismatches,
            )

        return CheckedCacheEntry(
            CacheEntryStatus.MATCH,
            value=payload,
            identity=stored_identity,
            current_identity=current,
        )

    def write_checked(
        self,
        key: str,
        value: object,
        *,
        identity: CacheIdentity | None = None,
        options: Mapping[str, object] | None = None,
    ) -> CacheIdentity:
        """Store ``value`` as an identity-bound checklist marker at ``key``.

        The value is wrapped in a versioned envelope that records the project
        root and the result-determining configuration, then written through
        the ordinary cache value machinery. Ordinary :meth:`get` calls on
        other keys are unaffected; the envelope is only interpreted by
        :meth:`read_checked`.

        Returns the identity the marker was bound to.
        """
        current = identity if identity is not None else self.identity_for(options)
        envelope = {
            "protocol": IDENTITY_PROTOCOL,
            "version": IDENTITY_FORMAT_VERSION,
            "identity": current.to_dict(),
            "fingerprint": current.fingerprint(),
            "payload": value,
        }
        self.set(key, envelope)
        return current

    def refresh_checked(self, key: str) -> bool:
        """Refresh a single identity-capability entry at ``key``.

        The entry is removed only when it is an identity-protocol envelope
        written by this capability. Ordinary raw cache values and
        unreadable/corrupt content at the same key are left untouched, so
        this never deletes another consumer's data.

        Returns ``True`` if a capability entry was removed.
        """
        path = self._getvaluepath(key)
        if not path.is_file():
            return False
        try:
            data = json.loads(path.read_text(encoding="UTF-8"))
        except (ValueError, OSError):
            return False
        if not _is_identity_envelope_data(data):
            return False
        path.unlink()
        return True

    def refresh_identity_entries(self, *, prefix: str | None = None) -> list[str]:
        """Refresh all entries that use the identity-checking capability.

        Scans the cache values directory and removes every recognized
        identity envelope, optionally restricted to logical keys starting
        with ``prefix`` (for example a plugin namespace such as
        ``"security/"``). Raw values written by ordinary plugins via
        :meth:`set` (including legacy checklist entries without an identity
        envelope) are never removed, so other cache consumers keep their own
        values.

        Returns the POSIX-style logical keys of the removed entries.
        """
        values_dir = self._cachedir / self._CACHE_PREFIX_VALUES
        removed: list[str] = []
        if not values_dir.is_dir():
            return removed

        for path in sorted(values_dir.rglob("*")):
            if not path.is_file():
                continue
            key = path.relative_to(values_dir).as_posix()
            if prefix is not None and not key.startswith(prefix):
                continue
            try:
                data = json.loads(path.read_text(encoding="UTF-8"))
            except (ValueError, OSError):
                continue
            if not _is_identity_envelope_data(data):
                continue
            try:
                path.unlink()
            except OSError as exc:
                self.warn(
                    f"could not refresh identity cache entry {key}: {exc}",
                    _ispytest=True,
                )
                continue
            removed.append(key)
        return removed

    def _ensure_cache_dir_and_supporting_files(self) -> None:
        """Create the cache dir and its supporting files."""
        if not self._cachedir.is_dir():
            _make_cachedir(self._cachedir)


class LFPluginCollWrapper:
    def __init__(self, lfplugin: LFPlugin) -> None:
        self.lfplugin = lfplugin
        self._collected_at_least_one_failure = False

    @hookimpl(wrapper=True)
    def pytest_make_collect_report(
        self, collector: nodes.Collector
    ) -> Generator[None, CollectReport, CollectReport]:
        res = yield
        if isinstance(collector, Session | Directory):
            # Sort any lf-paths to the beginning.
            lf_paths = self.lfplugin._last_failed_paths

            # Use stable sort to prioritize last failed.
            def sort_key(node: nodes.Item | nodes.Collector) -> bool:
                return node.path in lf_paths

            res.result = sorted(
                res.result,
                key=sort_key,
                reverse=True,
            )

        elif isinstance(collector, File):
            if collector.path in self.lfplugin._last_failed_paths:
                result = res.result
                lastfailed = self.lfplugin.lastfailed

                # Only filter with known failures.
                if not self._collected_at_least_one_failure:
                    if not any(x.id in lastfailed for x in result):
                        return res
                    self.lfplugin.config.pluginmanager.register(
                        LFPluginCollSkipfiles(self.lfplugin), "lfplugin-collskip"
                    )
                    self._collected_at_least_one_failure = True

                session = collector.session
                result[:] = [
                    x
                    for x in result
                    if x.id in lastfailed
                    # Include any passed arguments (not trivial to filter).
                    or session.isinitpath(x.path)
                    # Keep all sub-collectors.
                    or isinstance(x, nodes.Collector)
                ]

        return res


class LFPluginCollSkipfiles:
    def __init__(self, lfplugin: LFPlugin) -> None:
        self.lfplugin = lfplugin

    @hookimpl
    def pytest_make_collect_report(
        self, collector: nodes.Collector
    ) -> CollectReport | None:
        if isinstance(collector, File):
            if collector.path not in self.lfplugin._last_failed_paths:
                self.lfplugin._skipped_files += 1

                return CollectReport(collector.id, "passed", longrepr=None, result=[])
        return None


class LFPlugin:
    """Plugin which implements the --lf (run last-failing) option."""

    def __init__(self, config: Config) -> None:
        self.config = config
        active_keys = "lf", "failedfirst"
        self.active = any(config.getoption(key) for key in active_keys)
        assert config.cache
        self.lastfailed: dict[NodeId, bool] = {
            NodeId.parse(k): v
            for k, v in config.cache.get("cache/lastfailed", {}).items()
        }
        self._previously_failed_count: int | None = None
        self._report_status: str | None = None
        self._skipped_files = 0  # count skipped files during collection due to --lf

        if config.getoption("lf"):
            self._last_failed_paths = self.get_last_failed_paths()
            config.pluginmanager.register(
                LFPluginCollWrapper(self), "lfplugin-collwrapper"
            )

    def get_last_failed_paths(self) -> set[Path]:
        """Return a set with all Paths of the previously failed nodeids and
        their parents."""
        rootpath = self.config.rootpath
        result = set()
        for nodeid in self.lastfailed:
            path = rootpath / nodeid.path
            result.add(path)
            result.update(path.parents)
        return {x for x in result if x.exists()}

    def pytest_report_collectionfinish(self) -> str | None:
        if self.active and self.config.get_verbosity() >= 0:
            return f"run-last-failure: {self._report_status}"
        return None

    def pytest_runtest_logreport(self, report: TestReport) -> None:
        if (report.when == "call" and report.passed) or report.skipped:
            self.lastfailed.pop(report.id, None)
        elif report.failed:
            self.lastfailed[report.id] = True

    def pytest_collectreport(self, report: CollectReport) -> None:
        passed = report.outcome in ("passed", "skipped")
        if passed:
            report_id = report.id
            if report_id in self.lastfailed:
                self.lastfailed.pop(report_id)
                self.lastfailed.update((item.id, True) for item in report.result)
        else:
            self.lastfailed[report.id] = True

    @hookimpl(wrapper=True, tryfirst=True)
    def pytest_collection_modifyitems(
        self, config: Config, items: list[nodes.Item]
    ) -> Generator[None]:
        res = yield

        if not self.active:
            return res

        if self.lastfailed:
            previously_failed = []
            previously_passed = []
            for item in items:
                if item.id in self.lastfailed:
                    previously_failed.append(item)
                else:
                    previously_passed.append(item)
            self._previously_failed_count = len(previously_failed)

            if not previously_failed:
                # Running a subset of all tests with recorded failures
                # only outside of it.
                self._report_status = (
                    f"{len(self.lastfailed)} known failures not in selected tests"
                )
            else:
                if self.config.getoption("lf"):
                    items[:] = previously_failed
                    config.hook.pytest_deselected(items=previously_passed)
                else:  # --failedfirst
                    items[:] = previously_failed + previously_passed

                noun = "failure" if self._previously_failed_count == 1 else "failures"
                suffix = " first" if self.config.getoption("failedfirst") else ""
                self._report_status = (
                    f"rerun previous {self._previously_failed_count} {noun}{suffix}"
                )

            if self._skipped_files > 0:
                files_noun = "file" if self._skipped_files == 1 else "files"
                self._report_status += f" (skipped {self._skipped_files} {files_noun})"
        else:
            self._report_status = "no previously failed tests, "
            if self.config.getoption("last_failed_no_failures") == "none":
                self._report_status += "deselecting all items."
                config.hook.pytest_deselected(items=items[:])
                items[:] = []
            else:
                self._report_status += "not deselecting items."

        return res

    def pytest_sessionfinish(self, session: Session) -> None:
        config = self.config
        if config.getoption("cacheshow") or hasattr(config, "workerinput"):
            return

        assert config.cache is not None
        current_lastfailed = {str(k): v for k, v in self.lastfailed.items()}
        saved_lastfailed = config.cache.get("cache/lastfailed", {})
        if saved_lastfailed != current_lastfailed:
            config.cache.set("cache/lastfailed", current_lastfailed)


class NFPlugin:
    """Plugin which implements the --nf (run new-first) option."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.active = config.option.newfirst
        assert config.cache is not None
        self.cached_nodeids: set[NodeId] = {
            NodeId.parse(s) for s in config.cache.get("cache/nodeids", [])
        }

    @hookimpl(wrapper=True, tryfirst=True)
    def pytest_collection_modifyitems(self, items: list[nodes.Item]) -> Generator[None]:
        res = yield

        if self.active:
            new_items: dict[NodeId, nodes.Item] = {}
            other_items: dict[NodeId, nodes.Item] = {}
            for item in items:
                if item.id not in self.cached_nodeids:
                    new_items[item.id] = item
                else:
                    other_items[item.id] = item

            items[:] = self._get_increasing_order(
                new_items.values()
            ) + self._get_increasing_order(other_items.values())
            self.cached_nodeids.update(new_items)
        else:
            self.cached_nodeids.update(item.id for item in items)

        return res

    def _get_increasing_order(self, items: Iterable[nodes.Item]) -> list[nodes.Item]:
        return sorted(items, key=lambda item: item.path.stat().st_mtime, reverse=True)

    def pytest_sessionfinish(self) -> None:
        config = self.config
        if config.getoption("cacheshow") or hasattr(config, "workerinput"):
            return

        if config.getoption("collectonly"):
            return

        assert config.cache is not None
        config.cache.set("cache/nodeids", sorted(str(n) for n in self.cached_nodeids))


def pytest_addoption(parser: Parser) -> None:
    """Add command-line options for cache functionality.

    :param parser: Parser object to add command-line options to.
    """
    group = parser.getgroup("general")
    group.addoption(
        "--lf",
        "--last-failed",
        action="store_true",
        dest="lf",
        help="Rerun only the tests that failed at the last run (or all if none failed)",
    )
    group.addoption(
        "--ff",
        "--failed-first",
        action="store_true",
        dest="failedfirst",
        help="Run all tests, but run the last failures first. "
        "This may re-order tests and thus lead to "
        "repeated fixture setup/teardown.",
    )
    group.addoption(
        "--nf",
        "--new-first",
        action="store_true",
        dest="newfirst",
        help="Run tests from new files first, then the rest of the tests "
        "sorted by file mtime",
    )
    group.addoption(
        "--cache-show",
        action="append",
        nargs="?",
        dest="cacheshow",
        help=(
            "Show cache contents, don't perform collection or tests. "
            "Optional argument: glob (default: '*')."
        ),
    )
    group.addoption(
        "--cache-clear",
        action="store_true",
        dest="cacheclear",
        help="Remove all cache contents at start of test run",
    )
    cache_dir_default = ".pytest_cache"
    if "TOX_ENV_DIR" in os.environ:
        cache_dir_default = os.path.join(os.environ["TOX_ENV_DIR"], cache_dir_default)
    parser.addini("cache_dir", default=cache_dir_default, help="Cache directory path")
    group.addoption(
        "--lfnf",
        "--last-failed-no-failures",
        action="store",
        dest="last_failed_no_failures",
        choices=("all", "none"),
        default="all",
        help="With ``--lf``, determines whether to execute tests when there "
        "are no previously (known) failures or when no "
        "cached ``lastfailed`` data was found. "
        "``all`` (the default) runs the full test suite again. "
        "``none`` just emits a message about no known failures and exits successfully.",
    )


def pytest_cmdline_main(config: Config) -> int | ExitCode | None:
    if config.option.cacheshow and not config.option.help:
        from _pytest.main import wrap_session

        return wrap_session(config, cacheshow)
    return None


@hookimpl(tryfirst=True)
def pytest_configure(config: Config) -> None:
    """Configure cache system and register related plugins.

    Creates the Cache instance and registers the last-failed (LFPlugin)
    and new-first (NFPlugin) plugins with the plugin manager.

    :param config: pytest configuration object.
    """
    config.cache = Cache.for_config(config, _ispytest=True)
    config.pluginmanager.register(LFPlugin(config), "lfplugin")
    config.pluginmanager.register(NFPlugin(config), "nfplugin")


@fixture
def cache(request: FixtureRequest) -> Cache:
    """Return a cache object that can persist state between testing sessions.

    cache.get(key, default)
    cache.set(key, value)

    Keys must be ``/`` separated strings, where the first part is usually the
    name of your plugin or application to avoid clashes with other cache users.

    Values can be any object handled by the json stdlib module.
    """
    assert request.config.cache is not None
    return request.config.cache


def pytest_report_header(config: Config) -> str | None:
    """Display cachedir with --cache-show and if non-default."""
    if config.option.verbose > 0 or config.getini("cache_dir") != ".pytest_cache":
        assert config.cache is not None
        cachedir = config.cache._cachedir
        # TODO: evaluate generating upward relative paths
        # starting with .., ../.. if sensible

        try:
            displaypath = cachedir.relative_to(config.rootpath)
        except ValueError:
            displaypath = cachedir
        return f"cachedir: {displaypath}"
    return None


def cacheshow(config: Config, session: Session) -> int:
    """Display cache contents when --cache-show is used.

    Shows cached values and directories matching the specified glob pattern
    (default: '*'). Displays cache location, cached test results, and
    any cached directories created by plugins.

    :param config: pytest configuration object.
    :param session: pytest session object.
    :returns: Exit code (0 for success).
    """
    from pprint import pformat

    assert config.cache is not None

    tw = TerminalWriter()
    tw.line("cachedir: " + str(config.cache._cachedir))
    if not config.cache._cachedir.is_dir():
        tw.line("cache is empty")
        return 0

    glob = config.option.cacheshow[0]
    if glob is None:
        glob = "*"

    def globfiles(base: Path) -> Iterable[Path]:
        """Glob for files under `base`, discarding matches that escape it.

        A glob may contain `..` segments, which `rglob()` happily follows.
        """
        for x in base.rglob(glob):
            if x.is_file() and Path(os.path.normpath(x)).is_relative_to(base):
                yield x

    dummy = object()
    basedir = config.cache._cachedir
    vdir = basedir / Cache._CACHE_PREFIX_VALUES
    tw.sep("-", f"cache values for {glob!r}")
    for valpath in sorted(globfiles(vdir)):
        key = str(valpath.relative_to(vdir))
        val = config.cache.get(key, dummy)
        if val is dummy:
            tw.line(f"{key} contains unreadable content, will be ignored")
        else:
            tw.line(f"{key} contains:")
            for line in pformat(val).splitlines():
                tw.line("  " + line)

    ddir = basedir / Cache._CACHE_PREFIX_DIRS
    if ddir.is_dir():
        tw.sep("-", f"cache directories for {glob!r}")
        for p in sorted(globfiles(ddir)):
            key = str(p.relative_to(basedir))
            tw.line(f"{key} is a file of length {p.stat().st_size}")
    return 0
