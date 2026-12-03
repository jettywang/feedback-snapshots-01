import json

import pytest
import responses

from check_jsonschema.cachedownloader import CachePolicy
from check_jsonschema.schema_loader import SchemaLoader

MAIN_URI = "https://example.com/main.json"
REF_URI = "https://example.com/defs.json"
LASTMOD = "Sun, 01 Jan 2000 00:00:01 GMT"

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


def _queue_success(version):
    main = MAIN_V1 if version == 1 else MAIN_V2
    ref = DEFS_V1 if version == 1 else DEFS_V2
    responses.add(
        "GET", MAIN_URI, json=main, headers={"Last-Modified": LASTMOD}
    )
    responses.add("GET", REF_URI, json=ref, headers={"Last-Modified": LASTMOD})


@pytest.fixture
def instance_file(tmp_path):
    path = tmp_path / "instance.json"
    path.write_text(json.dumps({"value": "text"}))
    return path


def _loader(policy):
    return SchemaLoader(MAIN_URI, disable_cache=False, cache_policy=policy)


@pytest.mark.parametrize(
    "fallback_arg",
    ["fallback", None],
    ids=["fallback-allowed", "strict"],
)
@pytest.mark.parametrize("disable_cache", [False, True])
def test_cli_fallback_mode_cache_control(
    run_line, instance_file, fallback_arg, disable_cache
):
    _queue_success(1)
    args = ["check-jsonschema", "--schemafile", MAIN_URI]
    if fallback_arg is not None:
        args += ["--schema-fallback-mode", fallback_arg]
    if disable_cache:
        args += ["--no-cache"]
    args.append(str(instance_file))

    result = run_line(args)
    assert result.exit_code == 0, result.stderr


def test_cli_strict_fails_at_reference_but_fallback_recovers(run_line, instance_file):
    # prime generation 1 through the CLI
    _queue_success(1)
    run_line(["check-jsonschema", "--schemafile", MAIN_URI, str(instance_file)])

    # generation 2: main succeeds, reference is unavailable.
    # register enough responses for both the strict and fallback attempts
    for _ in range(2):
        responses.add("GET", MAIN_URI, json=MAIN_V2, headers={"Last-Modified": LASTMOD})
        responses.add("GET", REF_URI, body=ConnectionError("outage"))

    # strict must fail: it cannot accept the previous generation
    strict = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            MAIN_URI,
            "--schema-fallback-mode",
            "strict",
            str(instance_file),
        ]
    )
    assert strict.exit_code == 1
    assert "could not be downloaded" in strict.stderr.lower()

    # fallback in the same cache succeeds using generation 1 for both documents
    fallback = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            MAIN_URI,
            "--schema-fallback-mode",
            "fallback",
            str(instance_file),
        ]
    )
    assert fallback.exit_code == 0, fallback.stderr


def test_cli_rules_change_with_fallback_generation(run_line, tmp_path):
    pass_v1 = tmp_path / "v1.json"
    pass_v1.write_text(json.dumps({"value": "text"}))

    # generation 1 requires a string: this document passes
    _queue_success(1)
    assert (
        run_line(["check-jsonschema", "--schemafile", MAIN_URI, str(pass_v1)]).exit_code
        == 0
    )

    # generation 2 requires an integer, but downloading the reference fails
    for _ in range(2):
        responses.add(
            "GET", MAIN_URI, json=MAIN_V2, headers={"Last-Modified": LASTMOD}
        )
        responses.add("GET", REF_URI, body=ConnectionError("outage"))

    # strict errors out rather than evaluating either rule set
    strict = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            MAIN_URI,
            "--schema-fallback-mode",
            "strict",
            str(pass_v1),
        ]
    )
    assert strict.exit_code == 1

    # fallback evaluates under generation 1, so the string still passes
    fallback = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            MAIN_URI,
            "--schema-fallback-mode",
            "fallback",
            str(pass_v1),
        ]
    )
    assert fallback.exit_code == 0, fallback.stderr


def test_loaded_schema_reports_bytes_and_dialect_at_each_level(
    refs_cache_dir, tmp_path, url2cachepath
):
    main_cache_dir = tmp_path / ".cache" / "check_jsonschema" / "schemas"
    responses.add("GET", MAIN_URI, json=MAIN_V1, headers={"Last-Modified": LASTMOD})
    responses.add("GET", REF_URI, json=DEFS_V1, headers={"Last-Modified": LASTMOD})

    loader = _loader(CachePolicy.ALLOW_APPROVED_FALLBACK)
    loaded = loader.get_loaded_schema()

    # main document: bytes and dialect trace to what was validated
    assert loaded.source.content == json.dumps(MAIN_V1).encode()
    assert loaded.dialect == MAIN_V1["$schema"]
    assert loaded.source.origin == "download"

    # the reference is recorded with its own bytes and dialect
    source = loaded.references[REF_URI]
    assert source.content == json.dumps(DEFS_V1).encode()
    assert source.dialect is None  # draft-07 subschema has no $schema
    assert source.origin == "download"

    # nothing was written until commit, and the committed files match
    main_path = url2cachepath(main_cache_dir, MAIN_URI)
    ref_path = url2cachepath(refs_cache_dir, REF_URI)
    assert main_path.read_bytes() == json.dumps(MAIN_V1).encode()
    assert ref_path.read_bytes() == json.dumps(DEFS_V1).encode()


def test_failed_main_never_writes_a_partial_cache(
    tmp_path, monkeypatch, get_download_cache_loc, get_ref_cache_loc
):
    """If the main document cannot be fetched at all, no cache entry appears."""
    monkeypatch.setattr(
        "check_jsonschema.cachedownloader._base_cache_dir",
        lambda: str(tmp_path / ".cache"),
    )
    responses.add("GET", MAIN_URI, body=ConnectionError("outage"))

    loader = _loader(CachePolicy.ALLOW_APPROVED_FALLBACK)
    with pytest.raises(Exception):
        loader.get_loaded_schema()

    assert not get_download_cache_loc(MAIN_URI).exists()


def test_checker_records_provenance_of_actual_generation(
    tmp_path, monkeypatch
):
    """The result traces each checked file to the bytes and dialect used."""
    from check_jsonschema.cachedownloader import CachePolicy
    from check_jsonschema.checker import SchemaChecker
    from check_jsonschema.cli.main_command import build_schema_loader, build_instance_loader
    from check_jsonschema.cli.parse_result import ParseResult
    from check_jsonschema.formats import FormatOptions
    from check_jsonschema.regex_variants import RegexImplementation, RegexVariantName
    from check_jsonschema.reporter import TextReporter

    cache_root = tmp_path / ".cache"
    monkeypatch.setattr(
        "check_jsonschema.cachedownloader._base_cache_dir",
        lambda: str(cache_root),
    )
    responses.add("GET", MAIN_URI, json=MAIN_V1, headers={"Last-Modified": LASTMOD})
    responses.add("GET", REF_URI, json=DEFS_V1, headers={"Last-Modified": LASTMOD})

    instance = tmp_path / "instance.json"
    instance.write_text(json.dumps({"value": "text"}))

    args = ParseResult()
    args.schema_path = MAIN_URI
    args.schema_fallback_mode = "fallback"
    args.instancefiles = (open(instance, "rb"),)

    loader = build_schema_loader(args)
    regex_impl = RegexImplementation(RegexVariantName.default)
    checker = SchemaChecker(
        loader,
        build_instance_loader(args),
        TextReporter(verbosity=0),
        format_opts=FormatOptions(
            regex_impl=regex_impl, enabled=True, disabled_formats=()
        ),
        regex_impl=regex_impl,
    )
    result = checker._build_result()

    provenance = result.provenance[str(instance)]
    assert provenance.dialect == MAIN_V1["$schema"]
    assert provenance.schema_content == json.dumps(MAIN_V1).encode()
    assert provenance.schema_origin == "download"
    assert provenance.cache_policy == CachePolicy.ALLOW_APPROVED_FALLBACK.value
    ref = provenance.references[REF_URI]
    assert ref.content == json.dumps(DEFS_V1).encode()
    assert ref.origin == "download"
    assert ref.dialect is None
    # the string instance passed under this generation
    assert result.success
