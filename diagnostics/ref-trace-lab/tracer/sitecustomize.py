"""Reproducible tracer for check-jsonschema local $ref resolution.

Activated only when REFTRACE_FILE is set in the environment.  It patches, in
process, the exact call path used by check-jsonschema 0.40 / jsonschema 4.26 /
referencing 0.37:

  * builtins.open + the CPython audit hook  -> every physical file open
  * check_jsonschema.parsers.ParserSet.parse_file -> bytes actually parsed
  * referencing.Registry.get_or_retrieve -> registry-level cache vs retrieval
  * check_jsonschema.schema_loader.resolver.ResourceCache -> ref cache hit/miss
  * referencing.Resolver.lookup -> $ref evaluations (only refs that are entered)
  * jsonschema._keywords.ref / if_ -> ref keyword and conditional branches
  * check_jsonschema.checker.SchemaChecker._build_result / _run -> phases and
    the exception that aborts validation

Every event is one JSON line in REFTRACE_FILE.
"""
from __future__ import annotations

import builtins
import hashlib
import json
import os
import sys
import time
import traceback

TRACE_FILE = os.environ.get("REFTRACE_FILE")
RUN_LABEL = os.environ.get("REFTRACE_LABEL", "unlabeled")
WATCH_PREFIX = os.environ.get("REFTRACE_WATCH", "")

# "build" covers check_jsonschema's _check_schema metaschema validation;
# "validate" covers the actual instance validation driven by SchemaChecker.
PHASE = {"name": "import"}


def _current_phase() -> str:
    return PHASE["name"]

if TRACE_FILE:
    _fp = open(TRACE_FILE, "a", buffering=1, encoding="utf-8")
else:  # pragma: no cover - inactive tracer is a no-op
    _fp = None


def _emit(event: str, **fields) -> None:
    if _fp is None:
        return
    record = {
        "ts": round(time.time(), 6),
        "pid": os.getpid(),
        "run": RUN_LABEL,
        "phase": _current_phase(),
        "event": event,
        **fields,
    }
    _fp.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")


def _watched(path: str) -> bool:
    if not WATCH_PREFIX:
        return True
    try:
        return os.path.abspath(str(path)).startswith(WATCH_PREFIX)
    except Exception:
        return False


_REAL_OPEN = builtins.open


def _sha256_file(path) -> str | None:
    try:
        with _REAL_OPEN(path, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        return None


def _install_audit_open() -> None:
    def hook(event, args):
        if event != "open" or not args:
            return
        path = args[0]
        if not _watched(path):
            return
        mode = args[2] if len(args) > 2 else "r"
        if "b" not in str(mode):
            return
        _emit("audit.open.attempt", path=os.path.abspath(str(path)), mode=str(mode))

    sys.addaudithook(hook)

    real_open = _REAL_OPEN

    def traced_open(file, mode="r", *args, **kwargs):
        watched = _watched(file)
        if watched and "b" in str(mode):
            _emit(
                "open.enter",
                path=os.path.abspath(str(file)),
                mode=str(mode),
            )
            try:
                result = real_open(file, mode, *args, **kwargs)
            except Exception as exc:  # includes PermissionError
                _emit(
                    "open.error",
                    path=os.path.abspath(str(file)),
                    error_type=type(exc).__name__,
                    error=str(exc),
                    errno=getattr(exc, "errno", None),
                )
                raise
            _emit(
                "open.ok",
                path=os.path.abspath(str(file)),
            )
            return result
        return real_open(file, mode, *args, **kwargs)

    builtins.open = traced_open


def _install_parser_trace() -> None:
    from check_jsonschema.parsers import ParserSet

    real_parse_file = ParserSet.parse_file

    def traced_parse_file(self, path, default_filetype, force_filetype=None):
        abspath = os.path.abspath(str(path))
        _emit(
            "ref.read.enter",
            path=abspath,
            default_filetype=default_filetype,
            sha256_on_disk=_sha256_file(abspath),
        )
        try:
            parsed = real_parse_file(self, path, default_filetype, force_filetype)
        except Exception as exc:
            _emit(
                "ref.read.error",
                path=abspath,
                error_type=type(exc).__name__,
                error=str(exc),
                errno=getattr(exc, "errno", None),
                cause_type=type(exc.__cause__).__name__ if exc.__cause__ else None,
            )
            raise
        try:
            canonical = json.dumps(parsed, sort_keys=True, ensure_ascii=False)
            digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        except (TypeError, ValueError):
            digest = None
        _emit(
            "ref.read.ok",
            path=abspath,
            parsed_sha256=digest,
            title=parsed.get("title") if isinstance(parsed, dict) else None,
        )
        return parsed

    ParserSet.parse_file = traced_parse_file


def _install_registry_trace() -> None:
    from referencing import Registry
    from referencing import exceptions as referencing_exceptions

    real_get_or_retrieve = Registry.get_or_retrieve

    def traced_get_or_retrieve(self, uri):
        already = uri in self._resources
        _emit(
            "registry.lookup",
            uri=uri,
            registry_size=len(self),
            registry_hit=bool(already),
        )
        try:
            retrieved = real_get_or_retrieve(self, uri)
        except Exception as exc:
            _emit(
                "registry.retrieve.error",
                uri=uri,
                error_type=type(exc).__name__,
                error=str(exc),
                cause_type=type(exc.__cause__).__name__ if exc.__cause__ else None,
                is_unretrievable=isinstance(
                    exc, referencing_exceptions.Unretrievable
                ),
            )
            raise
        _emit(
            "registry.retrieve.ok",
            uri=uri,
            served_from="resource-cache/registry" if already else "fresh-retrieval",
        )
        return retrieved

    Registry.get_or_retrieve = traced_get_or_retrieve


def _install_resource_cache_trace() -> None:
    from check_jsonschema.schema_loader.resolver import ResourceCache

    real_contains = ResourceCache.__contains__
    real_getitem = ResourceCache.__getitem__
    real_setitem = ResourceCache.__setitem__

    def traced_contains(self, uri):
        hit = real_contains(self, uri)
        _emit(
            "resourcecache.check",
            uri=uri,
            cache_hit=bool(hit),
            cache_size=len(self._cache),
        )
        return hit

    def traced_getitem(self, uri):
        _emit("resourcecache.hit", uri=uri, cache_size=len(self._cache))
        return real_getitem(self, uri)

    def traced_setitem(self, uri, data):
        result = real_setitem(self, uri, data)
        _emit("resourcecache.store", uri=uri, cache_size=len(self._cache))
        return result

    ResourceCache.__contains__ = traced_contains
    ResourceCache.__getitem__ = traced_getitem
    ResourceCache.__setitem__ = traced_setitem


def _install_resolver_trace() -> None:
    from referencing._core import Resolver

    real_lookup = Resolver.lookup

    def traced_lookup(self, ref):
        _emit(
            "ref.eval.enter",
            ref=ref,
            base_uri=getattr(self, "_base_uri", None),
        )
        try:
            resolved = real_lookup(self, ref)
        except Exception as exc:
            _emit(
                "ref.eval.error",
                ref=ref,
                base_uri=getattr(self, "_base_uri", None),
                error_type=type(exc).__name__,
                error=str(exc),
                cause_type=type(exc.__cause__).__name__ if exc.__cause__ else None,
            )
            raise
        _emit(
            "ref.eval.ok",
            ref=ref,
            resolved_base_uri=getattr(resolved.resolver, "_base_uri", None),
        )
        return resolved

    Resolver.lookup = traced_lookup


def _install_keyword_trace() -> None:
    import jsonschema._keywords as keywords
    from jsonschema import validators as validators_module

    real_ref = keywords.ref
    real_if = keywords.if_

    def traced_ref(validator, ref, instance, schema):
        schema_path = list(getattr(validator, "absolute_schema_path", ()))
        instance_path = list(getattr(validator, "absolute_path", ()))
        _emit(
            "keyword.ref.enter",
            ref=ref,
            schema_path=schema_path,
            instance_path=instance_path,
        )
        return real_ref(validator, ref, instance, schema)

    def traced_if(validator, if_schema, instance, schema):
        schema_path = list(getattr(validator, "absolute_schema_path", ()))
        instance_path = list(getattr(validator, "absolute_path", ()))
        taken = bool(validator.evolve(schema=if_schema).is_valid(instance))
        branch = "then" if taken else ("else" if "else" in schema else "none")
        _emit(
            "keyword.if.decision",
            schema_path=schema_path,
            instance_path=instance_path,
            condition_valid=taken,
            branch_selected=branch,
            then_present="then" in schema,
            else_present="else" in schema,
        )
        if taken and "then" in schema:
            _emit(
                "branch.enter",
                branch="then",
                schema_path=schema_path + ["then"],
                instance_path=instance_path,
            )
        elif not taken and "else" in schema:
            _emit(
                "branch.enter",
                branch="else",
                schema_path=schema_path + ["else"],
                instance_path=instance_path,
            )
        return real_if(validator, if_schema, instance, schema)

    # The module functions are captured by value into each class' VALIDATORS
    # mapping, so patch the mappings in place rather than the module globals.
    patched_classes = 0
    for class_name in dir(validators_module):
        if not class_name.startswith("Draft") or not class_name.endswith(
            "Validator"
        ):
            continue
        validator_cls = getattr(validators_module, class_name)
        mapping = getattr(validator_cls, "VALIDATORS", None)
        if not isinstance(mapping, dict):
            continue
        if "$ref" in mapping:
            mapping["$ref"] = traced_ref
        if "dynamicRef" in mapping:
            mapping["dynamicRef"] = traced_ref
        if "if" in mapping:
            mapping["if"] = traced_if
        patched_classes += 1
    _emit("tracer.keywords.patched", validator_classes=patched_classes)


def _install_checker_trace() -> None:
    from check_jsonschema import checker as checker_module
    from check_jsonschema.checker import SchemaChecker
    from check_jsonschema.schema_loader import main as loader_main

    real_build = SchemaChecker._build_result
    real_run = SchemaChecker._run
    real_get_validator = SchemaChecker.get_validator
    real_check_schema = loader_main._check_schema

    def traced_check_schema(*args, **kwargs):
        previous = PHASE["name"]
        PHASE["name"] = "build.metaschema"
        _emit("phase.enter", phase="build.metaschema")
        try:
            return real_check_schema(*args, **kwargs)
        finally:
            PHASE["name"] = previous

    def traced_build(self):
        PHASE["name"] = "validate"
        _emit("phase.enter", phase="build_result")
        return real_build(self)

    def traced_get_validator(self, path, data):
        previous = PHASE["name"]
        PHASE["name"] = "validator.build"
        _emit(
            "phase.enter",
            phase="get_validator",
            instance_file=os.path.abspath(str(path)),
        )
        try:
            validator = real_get_validator(self, path, data)
        finally:
            PHASE["name"] = previous
        return validator

    def traced_run(self):
        PHASE["name"] = "run"
        _emit("phase.enter", phase="run")
        try:
            return real_run(self)
        except Exception as exc:
            _emit(
                "phase.abort",
                phase="run",
                error_type=type(exc).__name__,
                error=str(exc),
                traceback_tail=traceback.format_exc().splitlines()[-6:],
            )
            raise

    loader_main._check_schema = traced_check_schema
    SchemaChecker._build_result = traced_build
    SchemaChecker._run = traced_run
    SchemaChecker.get_validator = traced_get_validator
    checker_module._check_schema = traced_check_schema


def _install() -> None:
    _install_audit_open()
    _install_parser_trace()
    _install_registry_trace()
    _install_resource_cache_trace()
    _install_resolver_trace()
    _install_keyword_trace()
    _install_checker_trace()
    _emit("tracer.installed", python=sys.version.split()[0], cwd=os.getcwd())


if TRACE_FILE:
    _install()
