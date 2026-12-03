from __future__ import annotations

import calendar
import contextlib
import dataclasses
import enum
import hashlib
import io
import os
import platform
import shutil
import tempfile
import time
import typing as t

import requests

_LASTMOD_FMT = "%a, %d %b %Y %H:%M:%S %Z"


class CachePolicy(enum.Enum):
    """How downloads interact with previously cached copies.

    The policy belongs to a single schema load, not to the cache directory, so
    two callers can share a cache and still make different choices about a
    temporarily unavailable remote.
    """

    REQUIRE_CURRENT = "require-current"
    ALLOW_APPROVED_FALLBACK = "allow-approved-fallback"


Origin = t.Literal[
    "download", "cache", "fallback-cache", "local", "stdin", "builtin"
]

# A fetcher performs the network request for a URL and returns the raw bytes.
# It is the seam used by in-memory tests; production uses ``requests``.
FetchFunction = t.Callable[[str], bytes]


@dataclasses.dataclass(frozen=True)
class CacheEntry:
    """The content selected for one URL during a schema load."""

    uri: str
    cache_path: str | None
    content: bytes
    origin: Origin
    # the previously approved copy, when one exists
    cached_content: bytes | None = None


class CacheTransaction:
    """A single schema-loading operation over a shared cache directory.

    The transaction owns the fetch and fallback decisions for one schema
    generation: the main schema and each remote reference fetch through it. It
    stages downloaded bytes in memory, and only :meth:`commit` writes them to
    the cache. The schema loader commits after the main schema and all remote
    references have been fetched and parsed, so either the whole new generation
    becomes the approved copy or none of it does.

    With :attr:`CachePolicy.ALLOW_APPROVED_FALLBACK`, a transient failure
    switches the transaction into fallback mode: every URL is then served from
    its previously approved cached copy, including URLs downloaded earlier in
    this transaction. A new main document is therefore never paired with an old
    reference. With :attr:`CachePolicy.REQUIRE_CURRENT`, the failure is raised
    and the approved cached copy is untouched.
    """

    def __init__(
        self,
        main_downloader: "CacheDownloader",
        ref_downloader: "CacheDownloader",
        policy: CachePolicy,
        *,
        fetcher: FetchFunction | None = None,
    ) -> None:
        self._main_downloader = main_downloader
        self._ref_downloader = ref_downloader
        self.policy = policy
        self._fetcher = fetcher
        self._entries: dict[str, CacheEntry] = {}
        self._fallback_triggered = False
        self._committed = False

    @property
    def fallback_triggered(self) -> bool:
        return self._fallback_triggered

    @property
    def committed(self) -> bool:
        return self._committed

    @property
    def fallback_used(self) -> bool:
        """Whether any selected document came from the approved fallback copy."""
        return self._fallback_triggered or any(
            entry.origin == "fallback-cache" for entry in self._entries.values()
        )

    def _downloader_for(self, role: "CacheRole") -> "CacheDownloader":
        if role == "main":
            return self._main_downloader
        return self._ref_downloader

    def cache_path(self, file_url: str, *, role: "CacheRole" = "ref") -> str | None:
        return self._downloader_for(role).cache_path(url_to_cache_filename(file_url))

    def entries(self) -> dict[str, CacheEntry]:
        return dict(self._entries)

    def entry_for(self, file_url: str) -> CacheEntry | None:
        return self._entries.get(file_url)

    def _cached_content(self, dest: str | None) -> bytes | None:
        if dest is None or not os.path.exists(dest):
            return None
        with open(dest, "rb") as fp:
            return fp.read()

    def _fallback_entry(
        self, file_url: str, dest: str | None, cached_content: bytes | None
    ) -> CacheEntry:
        existing = self._entries.get(file_url)
        if existing is not None and existing.cached_content is not None:
            cached_content = existing.cached_content
        if dest is None or cached_content is None:
            raise FailedDownloadError(
                "cannot fall back to an approved cached schema: "
                f"no previously cached copy of {file_url}"
            )
        entry = CacheEntry(
            uri=file_url,
            cache_path=dest,
            content=cached_content,
            origin="fallback-cache",
            cached_content=cached_content,
        )
        # keep the transaction's selected generation in sync
        self._entries[file_url] = entry
        return entry

    def fetch(
        self,
        file_url: str,
        *,
        role: "CacheRole" = "ref",
        content_ok: t.Callable[[bytes], t.Any] | None = None,
    ) -> CacheEntry:
        """Select the bytes for ``file_url`` without writing to the cache.

        ``content_ok`` validates the downloaded bytes and may raise
        :class:`ValueError`; such a failure is handled like a failed download.
        """
        dest = self.cache_path(file_url, role=role)
        cached_content = self._cached_content(dest)

        # Once fallback is active, the whole generation is rebuilt from the
        # approved copies, even URLs downloaded successfully earlier.
        if self._fallback_triggered:
            return self._fallback_entry(file_url, dest, cached_content)

        existing = self._entries.get(file_url)
        if existing is not None:
            return existing

        try:
            content = self._network_fetch(
                file_url, dest, cached_content, content_ok=content_ok
            )
        except FailedDownloadError as e:
            if (
                self.policy is CachePolicy.ALLOW_APPROVED_FALLBACK
                and cached_content is not None
            ):
                self._fallback_triggered = True
                return self._fallback_entry(file_url, dest, cached_content)
            raise

        if content is None:
            assert cached_content is not None
            entry = CacheEntry(
                uri=file_url,
                cache_path=dest,
                content=cached_content,
                origin="cache",
                cached_content=cached_content,
            )
        else:
            entry = CacheEntry(
                uri=file_url,
                cache_path=dest,
                content=content,
                origin="download",
                cached_content=cached_content,
            )
        self._entries[file_url] = entry
        return entry

    def _network_fetch(
        self,
        file_url: str,
        dest: str | None,
        cached_content: bytes | None,
        *,
        content_ok: t.Callable[[bytes], t.Any] | None,
    ) -> bytes | None:
        """Return new bytes, or ``None`` when the approved cache is up to date."""
        if self._fetcher is not None:
            try:
                content = self._fetcher(file_url)
            except Exception as e:
                raise FailedDownloadError("encountered error during download") from e
            if content_ok is not None:
                try:
                    content_ok(content)
                except ValueError as e:
                    raise FailedDownloadError(
                        f"downloaded content for {file_url} was invalid"
                    ) from e
            return content

        if content_ok is None:

            def response_ok_content(content: bytes) -> bool:
                return True

        else:

            def response_ok_content(content: bytes) -> bool:
                try:
                    content_ok(content)
                    return True
                except ValueError:
                    return False

        def check_response_for_download(response: requests.Response) -> bool:
            if self._cache_hit(dest, response, cached_content):
                return True
            return response_ok_content(response.content)

        response = _get_request(file_url, response_ok=check_response_for_download)
        # a cache hit short-circuits content validation; no new bytes are needed
        if self._cache_hit(dest, response, cached_content):
            return None
        return response.content

    def _cache_hit(
        self,
        dest: str | None,
        response: requests.Response,
        cached_content: bytes | None,
    ) -> bool:
        if dest is None or cached_content is None:
            return False
        return _cache_hit(dest, response)

    def commit(self) -> None:
        """Publish the staged generation, atomically and only after success."""
        if self._committed or self._fallback_triggered:
            return
        for entry in self._entries.values():
            if entry.origin != "download":
                continue
            if entry.cache_path is None:
                # caching disabled: the bytes were used but not persisted
                continue
            os.makedirs(os.path.dirname(entry.cache_path), exist_ok=True)
            _atomic_write(entry.cache_path, entry.content)
        self._committed = True


CacheRole = t.Literal["main", "ref"]


def _base_cache_dir() -> str | None:
    sysname = platform.system()

    # on windows, try to get the appdata env var
    # this *could* result in cache_dir=None, which is fine, just skip caching in
    # that case
    if sysname == "Windows":
        cache_dir = os.getenv("LOCALAPPDATA", os.getenv("APPDATA"))
    # macOS -> app support dir
    elif sysname == "Darwin":
        cache_dir = os.path.expanduser("~/Library/Caches")
    # default for unknown platforms, namely linux behavior
    # use XDG env var and default to ~/.cache/
    else:
        cache_dir = os.getenv("XDG_CACHE_HOME", os.path.expanduser("~/.cache"))

    return cache_dir


def _resolve_cache_dir(dirname: str) -> str | None:
    cache_dir = _base_cache_dir()
    if cache_dir:
        cache_dir = os.path.join(cache_dir, "check_jsonschema", dirname)
    return cache_dir


def _lastmod_from_response(response: requests.Response) -> float:
    try:
        return calendar.timegm(
            time.strptime(response.headers["last-modified"], _LASTMOD_FMT)
        )
    # OverflowError: time outside of platform-specific bounds
    # ValueError: malformed/unparseable
    # LookupError: no such header
    except (OverflowError, ValueError, LookupError):
        return 0.0


def _get_request(
    file_url: str, *, response_ok: t.Callable[[requests.Response], bool]
) -> requests.Response:
    num_retries = 2
    r: requests.Response | None = None
    for _attempt in range(num_retries + 1):
        try:
            r = requests.get(file_url, stream=True)
        except (requests.RequestException, OSError) as e:
            if _attempt == num_retries:
                raise FailedDownloadError("encountered error during download") from e
            continue
        if r.ok and response_ok(r):
            return r
    assert r is not None
    raise FailedDownloadError(
        f"got response with status={r.status_code}, retries exhausted"
    )


def _atomic_write(dest: str, content: bytes) -> None:
    # download to a temp file and then move to the dest
    # this makes the download safe if run in parallel (parallel runs
    # won't create a new empty file for writing and cause failures)
    fp = tempfile.NamedTemporaryFile(mode="wb", delete=False)
    fp.write(content)
    fp.close()
    shutil.copy(fp.name, dest)
    os.remove(fp.name)


def _cache_hit(cachefile: str, response: requests.Response) -> bool:
    # no file? miss
    if not os.path.exists(cachefile):
        return False

    # compare mtime on any cached file against the remote last-modified time
    # it is considered a hit if the local file is at least as new as the remote file
    local_mtime = os.path.getmtime(cachefile)
    remote_mtime = _lastmod_from_response(response)
    return local_mtime >= remote_mtime


def url_to_cache_filename(ref_url: str) -> str:
    """
    Given a schema URL, convert it to a filename for caching in a cache dir.

    Rules are as follows:
    - the base filename is an sha256 hash of the URL
    - if the filename ends in an extension (.json, .yaml, etc) that extension
      is appended to the hash

    Preserving file extensions preserves the extension-based logic used for parsing, and
    it also helps a local editor (browsing the cache) identify filetypes.
    """
    filename = hashlib.sha256(ref_url.encode()).hexdigest()
    if "." in (last_part := ref_url.rpartition("/")[-1]):
        _, _, extension = last_part.rpartition(".")
        filename = f"{filename}.{extension}"
    return filename


class FailedDownloadError(Exception):
    pass


class CacheDownloader:
    def __init__(
        self,
        cache_dir: str,
        *,
        disable_cache: bool = False,
        fetcher: FetchFunction | None = None,
    ) -> None:
        self._cache_dir = _resolve_cache_dir(cache_dir)
        self._disable_cache = disable_cache
        self._fetcher = fetcher

    @property
    def cache_enabled(self) -> bool:
        return bool(self._cache_dir) and not self._disable_cache

    def cache_path(self, filename: str) -> str | None:
        if not self.cache_enabled:
            return None
        assert self._cache_dir is not None
        return os.path.join(self._cache_dir, filename)

    def _download(
        self,
        file_url: str,
        filename: str,
        response_ok: t.Callable[[requests.Response], bool],
    ) -> str:
        assert self._cache_dir is not None
        os.makedirs(self._cache_dir, exist_ok=True)
        dest = os.path.join(self._cache_dir, filename)

        def check_response_for_download(r: requests.Response) -> bool:
            # if the response indicates a cache hit, treat it as valid
            # this ensures that we short-circuit any further evaluation immediately on
            # a hit
            if _cache_hit(dest, r):
                return True
            # we now know it's not a hit, so validate the content (forces download)
            return response_ok(r)

        response = _get_request(file_url, response_ok=check_response_for_download)
        # check to see if we have a file which matches the connection
        # only download if we do not (cache miss, vs hit)
        if not _cache_hit(dest, response):
            _atomic_write(dest, response.content)

        return dest

    @contextlib.contextmanager
    def open(
        self,
        file_url: str,
        filename: str,
        validate_response: t.Callable[[requests.Response], bool],
    ) -> t.Iterator[t.IO[bytes]]:
        if (not self._cache_dir) or self._disable_cache:
            yield io.BytesIO(
                _get_request(file_url, response_ok=validate_response).content
            )
        else:
            with open(
                self._download(file_url, filename, response_ok=validate_response), "rb"
            ) as fp:
                yield fp

    def bind(
        self,
        file_url: str,
        filename: str | None = None,
        validation_callback: t.Callable[[bytes], t.Any] | None = None,
    ) -> BoundCacheDownloader:
        return BoundCacheDownloader(
            file_url, self, filename=filename, validation_callback=validation_callback
        )


class BoundCacheDownloader:
    def __init__(
        self,
        file_url: str,
        downloader: CacheDownloader,
        *,
        filename: str | None = None,
        validation_callback: t.Callable[[bytes], t.Any] | None = None,
    ) -> None:
        self._file_url = file_url
        self._filename = filename or url_to_cache_filename(file_url)
        self._downloader = downloader
        self._validation_callback = validation_callback

    @contextlib.contextmanager
    def open(self) -> t.Iterator[t.IO[bytes]]:
        with self._downloader.open(
            self._file_url,
            self._filename,
            validate_response=self._validate_response,
        ) as fp:
            yield fp

    def _validate_response(self, response: requests.Response) -> bool:
        if not self._validation_callback:
            return True

        try:
            self._validation_callback(response.content)
            return True
        except ValueError:
            return False
