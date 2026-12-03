"""Tests for per-call schema cache fallback semantics.

Two callers share one cache directory: one allows a previously approved copy
when a download temporarily fails, the other requires the current version. The
tests below interleave those policies and fail specifically at reference fetch.
"""

from __future__ import annotations

import json

import pytest
import requests

from check_jsonschema.cachedownloader import CachePolicy, FailedDownloadError
from check_jsonschema.schema_loader import SchemaLoader

MAIN_URI = "https://example.com/main.json"
REF_URI = "https://example.com/defs.json"

MAIN_V1 = {
    "$schema": "http://json-schema.org/draft-07/schema",
    "properties": {"value": {"$ref": "./defs.json"}},
    "additionalProperties": False,
    "title": "main-v1",
}
MAIN_V2 = {
    "$schema": "http://json-schema.org/draft-07/schema",
    "properties": {"value": {"$ref": "./defs.json"}},
    "additionalProperties": False,
    "title": "main-v2",
}
DEFS_V1 = {"type": "string", "title": "defs-v1"}
DEFS_V2 = {"type": "integer", "title": "defs-v2"}


class FakeServer:
    """An in-memory download source with a switchable outage."""

    def __init__(self) -> None:
        self.version = 1
        self.fail_main = False
        self.fail_ref = False
        self.calls: list[str] = []

    def fetch(self, url: str) -> bytes:
        self.calls.append(url)
        if url == MAIN_URI:
            if self.fail_main:
                raise requests.ConnectionError("main unavailable")
            doc = MAIN_V1 if self.version == 1 else MAIN_V2
            return json.dumps(doc).encode()
        if url == REF_URI:
            if self.fail_ref:
                raise requests.ConnectionError("ref unavailable")
            doc = DEFS_V1 if self.version == 1 else DEFS_V2
            return json.dumps(doc).encode()
        raise AssertionError(f"unexpected URL {url}")


def _load(server: FakeServer, policy: CachePolicy) -> SchemaLoader:
    loader = SchemaLoader(
        MAIN_URI,
        disable_cache=False,
        cache_policy=policy,
        fetcher=server.fetch,
    )
    loader.get_loaded_schema()
    return loader


@pytest.fixture
def cache_root(tmp_path, monkeypatch):
    # The shared autouse fixture patches _base_cache_dir; rather than replace the
    # module attribute (which would defeat that test), give this module its own
    # root by re-patching inside the test's monkeypatch scope.
    with monkeypatch.context() as m:
        m.setattr(
            "check_jsonschema.cachedownloader._base_cache_dir",
            lambda: str(tmp_path / "cache"),
        )
        yield tmp_path / "cache"


def _cache_time(root):
    from check_jsonschema.cachedownloader import url_to_cache_filename

    return {
        "main": root
        / "check_jsonschema"
        / "schemas"
        / url_to_cache_filename(MAIN_URI),
        "ref": root / "check_jsonschema" / "refs" / url_to_cache_filename(REF_URI),
    }


def test_prime_then_fallback_is_one_generation(cache_root):
    server = FakeServer()
    loader = _load(server, CachePolicy.ALLOW_APPROVED_FALLBACK)
    loaded = loader.get_loaded_schema()
    assert loaded.schema["title"] == "main-v1"
    assert loaded.source.origin == "download"
    assert loaded.references[REF_URI].content == json.dumps(DEFS_V1).encode()

    # version 2 exists remotely, the main document downloads, but the reference
    # fails. Fallback must not mix main-v2 with defs-v1.
    server.version = 2
    server.fail_ref = True
    loader = _load(server, CachePolicy.ALLOW_APPROVED_FALLBACK)
    loaded = loader.get_loaded_schema()

    assert loaded.fallback_used is True
    assert loaded.source.origin == "fallback-cache"
    assert loaded.schema["title"] == "main-v1"
    assert loaded.source.content == json.dumps(MAIN_V1).encode()
    assert loaded.references[REF_URI].origin == "fallback-cache"
    assert loaded.references[REF_URI].content == json.dumps(DEFS_V1).encode()

    # the approved cache still holds generation 1, not a partial generation 2
    paths = _cache_time(cache_root)
    assert paths["main"].read_bytes() == json.dumps(MAIN_V1).encode()
    assert paths["ref"].read_bytes() == json.dumps(DEFS_V1).encode()


def test_strict_failure_does_not_poison_allowed_copy(cache_root):
    server = FakeServer()
    _load(server, CachePolicy.ALLOW_APPROVED_FALLBACK)

    # a strict caller now hits an outage at the reference and must fail
    server.version = 2
    server.fail_ref = True
    with pytest.raises(FailedDownloadError):
        _load(server, CachePolicy.REQUIRE_CURRENT)

    paths = _cache_time(cache_root)
    # the approved copy is still generation 1 and still readable
    assert paths["main"].read_bytes() == json.dumps(MAIN_V1).encode()
    assert paths["ref"].read_bytes() == json.dumps(DEFS_V1).encode()

    # a later fallback caller can still read that copy, unchanged
    server.fail_main = True
    loader = _load(server, CachePolicy.ALLOW_APPROVED_FALLBACK)
    loaded = loader.get_loaded_schema()
    assert loaded.fallback_used is True
    assert loaded.schema["title"] == "main-v1"


def test_strict_requires_current_and_recovers(cache_root):
    server = FakeServer()
    _load(server, CachePolicy.ALLOW_APPROVED_FALLBACK)

    server.version = 2
    loader = _load(server, CachePolicy.REQUIRE_CURRENT)
    loaded = loader.get_loaded_schema()
    assert loaded.fallback_used is False
    assert loaded.source.origin == "download"
    assert loaded.schema["title"] == "main-v2"
    assert loaded.references[REF_URI].content == json.dumps(DEFS_V2).encode()

    paths = _cache_time(cache_root)
    assert paths["ref"].read_bytes() == json.dumps(DEFS_V2).encode()


def test_fallback_without_approved_copy_fails(cache_root):
    server = FakeServer()
    server.fail_ref = True

    with pytest.raises(FailedDownloadError):
        _load(server, CachePolicy.ALLOW_APPROVED_FALLBACK)


def _validator(loader: SchemaLoader):
    from check_jsonschema.formats import FormatOptions
    from check_jsonschema.regex_variants import RegexImplementation, RegexVariantName

    regex_impl = RegexImplementation(RegexVariantName.default)
    return loader.get_validator(
        "instance",
        {},
        FormatOptions(
            regex_impl=regex_impl, enabled=True, disabled_formats=()
        ),
        regex_impl,
        False,
    )


def test_interleaved_policies_trace_at_reference_failure(cache_root):
    """Run both policies interleaved, failing at the reference, then recover.

    At each step check the bytes actually used, the rule result, and the
    version left behind in the cache.
    """
    server = FakeServer()
    # generation 1 requires a string; generation 2 requires an integer
    string_doc = {"value": "text"}
    integer_doc = {"value": 1}

    # step 1: both callers populate generation 1
    strict = _load(server, CachePolicy.REQUIRE_CURRENT)
    fallback = _load(server, CachePolicy.ALLOW_APPROVED_FALLBACK)
    assert strict.get_loaded_schema().schema["title"] == "main-v1"
    assert fallback.get_loaded_schema().schema["title"] == "main-v1"
    assert list(_validator(strict).iter_errors(string_doc)) == []
    assert list(_validator(strict).iter_errors(integer_doc))

    # step 2: version 2 is published; fail the reference midway
    server.version = 2
    server.fail_ref = True

    # allowed caller falls back to the complete generation 1
    fallback = _load(server, CachePolicy.ALLOW_APPROVED_FALLBACK)
    allowed_loaded = fallback.get_loaded_schema()
    assert allowed_loaded.fallback_used is True
    assert allowed_loaded.source.content == json.dumps(MAIN_V1).encode()
    assert allowed_loaded.references[REF_URI].content == json.dumps(DEFS_V1).encode()
    # the rules evaluated are generation 1's: strings pass, integers fail
    assert list(_validator(fallback).iter_errors(string_doc)) == []
    assert list(_validator(fallback).iter_errors(integer_doc))

    # strict caller in the same cache fails and leaves generation 1 intact
    with pytest.raises(FailedDownloadError):
        _load(server, CachePolicy.REQUIRE_CURRENT)
    paths = _cache_time(cache_root)
    assert paths["main"].read_bytes() == json.dumps(MAIN_V1).encode()
    assert paths["ref"].read_bytes() == json.dumps(DEFS_V1).encode()

    # step 3: the reference comes back; strict loads generation 2 completely
    server.fail_ref = False
    strict = _load(server, CachePolicy.REQUIRE_CURRENT)
    strict_loaded = strict.get_loaded_schema()
    assert strict_loaded.fallback_used is False
    assert strict_loaded.schema["title"] == "main-v2"
    assert strict_loaded.references[REF_URI].content == json.dumps(DEFS_V2).encode()
    assert paths["main"].read_bytes() == json.dumps(MAIN_V2).encode()
    assert paths["ref"].read_bytes() == json.dumps(DEFS_V2).encode()
    # now the rules are generation 2's: integers pass, strings fail
    assert list(_validator(strict).iter_errors(integer_doc)) == []
    assert list(_validator(strict).iter_errors(string_doc))

    # step 4: both copies now serve generation 2 and the approved cache matches
    fallback = _load(server, CachePolicy.ALLOW_APPROVED_FALLBACK)
    recovered = fallback.get_loaded_schema()
    assert recovered.fallback_used is False
    assert recovered.source.content == json.dumps(MAIN_V2).encode()
    assert recovered.references[REF_URI].content == json.dumps(DEFS_V2).encode()
    assert list(_validator(fallback).iter_errors(integer_doc)) == []


@pytest.mark.parametrize(
    "fail_attr", ["fail_main", "fail_ref"], ids=["main-outage", "ref-outage"]
)
def test_allowed_fallback_is_byte_exact_at_each_level(cache_root, fail_attr):
    server = FakeServer()
    _load(server, CachePolicy.ALLOW_APPROVED_FALLBACK)

    setattr(server, fail_attr, True)
    server.version = 2
    loader = _load(server, CachePolicy.ALLOW_APPROVED_FALLBACK)
    loaded = loader.get_loaded_schema()

    assert loaded.fallback_used is True
    assert loaded.source.content == json.dumps(MAIN_V1).encode()
    assert loaded.references[REF_URI].content == json.dumps(DEFS_V1).encode()

    paths = _cache_time(cache_root)
    assert paths["main"].read_bytes() == json.dumps(MAIN_V1).encode()
    assert paths["ref"].read_bytes() == json.dumps(DEFS_V1).encode()
