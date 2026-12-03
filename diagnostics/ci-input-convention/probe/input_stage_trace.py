#!/usr/bin/env python3
"""Stage/shape tracer for the check-jsonschema input pipeline (FB-58399).

It drives the *real* library stages used by ``check-jsonschema`` for one input
delivery and records, in order:

  1. format selection  -- identify_filetype.path_to_type + ParserSet.get,
                          including the --force-filetype / --default-filetype
                          decision (auto-detection and explicit override both
                          stay on the upstream code paths);
  2. parsing           -- ParserSet.parse_data_with_path;
  3. data transform    -- Transform / TRANSFORM_LIBRARY (e.g. azure-pipelines),
                          with a structural before/after shape diff;
  4. validator input   -- the exact instance object handed to the jsonschema
                          validator built by BuiltinSchemaLoader;
  5. validation        -- pass/fail plus shape-only error locators/keywords.

Diagnostics are shape-only: scalar values are never copied. Strings are reduced
to their length; only object keys (field names) and type/length metadata are
retained. Source bytes are identified by length and SHA-256 only.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import typing as t

from check_jsonschema.formats import FormatOptions
from check_jsonschema.identify_filetype import _EXTENSION_MAP, path_to_type
from check_jsonschema.parsers import ParseError, ParserSet
from check_jsonschema.regex_variants import RegexImplementation, RegexVariantName
from check_jsonschema.schema_loader import BuiltinSchemaLoader
from check_jsonschema.transforms import TRANSFORM_LIBRARY, Transform

SHAPE_MAX_DEPTH = 7
SHAPE_MAX_FIELDS = 12
SHAPE_MAX_ITEMS = 6
MAX_ERROR_LOCATORS = 40


def shape_summary(value: t.Any, *, depth: int = 0) -> dict[str, t.Any]:
    """Return a recursive type/key/length shape; never include scalar values."""
    if depth >= SHAPE_MAX_DEPTH:
        return {"kind": "depth-limit"}
    if isinstance(value, dict):
        keys = [str(key) for key in value.keys()]
        fields = {}
        for key in keys[:SHAPE_MAX_FIELDS]:
            fields[key] = shape_summary(value[key], depth=depth + 1)
        return {
            "kind": "object",
            "key_count": len(keys),
            "keys": keys,
            "fields": fields,
            "truncated": len(keys) > SHAPE_MAX_FIELDS,
        }
    if isinstance(value, list):
        return {
            "kind": "array",
            "length": len(value),
            "items": [
                shape_summary(item, depth=depth + 1) for item in value[:SHAPE_MAX_ITEMS]
            ],
            "truncated": len(value) > SHAPE_MAX_ITEMS,
        }
    if value is None:
        kind = "null"
    elif isinstance(value, bool):
        kind = "boolean"
    elif isinstance(value, int):
        kind = "integer"
    elif isinstance(value, float):
        kind = "number"
    elif isinstance(value, str):
        return {"kind": "string", "length": len(value)}
    elif isinstance(value, bytes):
        return {"kind": "bytes", "length": len(value)}
    else:
        kind = type(value).__name__
    return {"kind": kind}


def shape_fingerprint(shape: dict[str, t.Any]) -> str:
    blob = json.dumps(shape, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def shape_diff(
    before: t.Any,
    after: t.Any,
    *,
    path: str = "$",
    out: list[dict[str, t.Any]] | None = None,
) -> list[dict[str, t.Any]]:
    """Compare two shape trees and report structural changes by JSON path."""
    if out is None:
        out = []
    if before.get("kind") != after.get("kind"):
        out.append(
            {
                "path": path,
                "change": "kind",
                "before": before.get("kind"),
                "after": after.get("kind"),
            }
        )
        return out
    kind = before.get("kind")
    if kind == "object":
        bkeys = list(before.get("keys", []))
        akeys = list(after.get("keys", []))
        added = [k for k in akeys if k not in bkeys]
        removed = [k for k in bkeys if k not in akeys]
        if added:
            out.append({"path": path, "change": "keys_added", "keys": added})
        if removed:
            out.append({"path": path, "change": "keys_removed", "keys": removed})
        bfields = before.get("fields", {})
        afields = after.get("fields", {})
        for key in bkeys:
            if key in afields and key in bfields:
                shape_diff(bfields[key], afields[key], path=f"{path}.{key}", out=out)
    elif kind == "array":
        if before.get("length") != after.get("length"):
            out.append(
                {
                    "path": path,
                    "change": "length",
                    "before_length": before.get("length"),
                    "after_length": after.get("length"),
                }
            )
        bitems = before.get("items", [])
        aitems = after.get("items", [])
        for index, (bitem, aitem) in enumerate(zip(bitems, aitems)):
            shape_diff(bitem, aitem, path=f"{path}[{index}]", out=out)
    return out


def _error_locators(err: t.Any) -> list[dict[str, str]]:
    locators: list[dict[str, str]] = []

    def walk(error: t.Any) -> None:
        locators.append({"path": error.json_path, "keyword": str(error.validator)})
        for sub in error.context:
            walk(sub)

    walk(err)
    return locators[:MAX_ERROR_LOCATORS]


def trace_delivery(
    *,
    route: str,
    label: str,
    source: str,
    display_name: str,
    raw_bytes: bytes,
    default_filetype: str,
    force_filetype: str | None,
    transform_name: str | None,
    schema_name: str,
) -> dict[str, t.Any]:
    transform = TRANSFORM_LIBRARY[transform_name] if transform_name else Transform()
    parser_set = ParserSet(
        modify_yaml_implementation=transform.modify_yaml_implementation
    )

    record: dict[str, t.Any] = {
        "route": route,
        "label": label,
        "source": source,
        "input_name": display_name,
        "byte_length": len(raw_bytes),
        "content_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "options": {
            "default_filetype": default_filetype,
            "force_filetype": force_filetype,
            "data_transform": transform_name or None,
            "schema": schema_name,
        },
        "stages": {},
    }

    # Stage 1: format selection (same decision code as ParserSet.get)
    if isinstance(display_name, str):
        raw_ext = display_name.rpartition(".")[2]
    else:
        raw_ext = display_name.suffix.lstrip(".")
    detected_tag = path_to_type(display_name, default_type=default_filetype)
    try:
        load_func = parser_set.get(display_name, default_filetype, force_filetype)
        selected_tag = next(
            (tag for tag, func in parser_set._by_tag.items() if func is load_func),
            detected_tag,
        )
        selection_ok = True
        selection_error = None
    except ParseError as exc:
        selected_tag = None
        selection_ok = False
        selection_error = f"{type(exc).__name__}: {exc}"
    if force_filetype:
        basis = "explicit_force_filetype"
    elif raw_ext in _EXTENSION_MAP:
        basis = "extension_map"
    else:
        basis = f"default_filetype({default_filetype})"
    record["stages"]["format_selection"] = {
        "status": "selected" if selection_ok else "error",
        "raw_extract": raw_ext,
        "extension_map_tag": _EXTENSION_MAP.get(raw_ext),
        "detected_tag_without_force": detected_tag,
        "forced_tag": force_filetype,
        "selected_parser_tag": selected_tag,
        "selection_basis": basis,
        "error": selection_error,
    }
    if not selection_ok:
        record["stages"]["parse"] = {
            "status": "skipped",
            "reason": "format_selection_failed",
        }
        record["stages"]["transform"] = {
            "status": "skipped",
            "requested": transform_name or "identity_default",
            "reason": "parse_not_attempted",
        }
        record["stages"]["validator_input"] = {
            "status": "skipped",
            "reason": "no_instance",
        }
        record["stages"]["validation"] = {"status": "skipped", "reason": "no_instance"}
        record["overall"] = "format_selection_failed"
        return record

    # Stage 2: parsing (same call as InstanceLoader.iter_files)
    try:
        data = parser_set.parse_data_with_path(
            io.BytesIO(raw_bytes), display_name, default_filetype, force_filetype
        )
    except ParseError as exc:
        record["stages"]["parse"] = {
            "status": "parse_error",
            "error_type": type(exc).__name__,
            "message": str(exc),
            "cause_type": (
                type(exc.__cause__).__name__ if exc.__cause__ is not None else None
            ),
        }
        record["stages"]["transform"] = {
            "status": "not_run",
            "requested": transform_name or "identity_default",
            "reason": "parse_failed",
        }
        record["stages"]["validator_input"] = {
            "status": "absent",
            "reason": "parse_failed",
        }
        record["stages"]["validation"] = {"status": "not_run", "reason": "parse_failed"}
        record["overall"] = "parse_error"
        return record
    record["stages"]["parse"] = {"status": "parsed", "parser_tag": selected_tag}

    # Stage 3: transform (InstanceLoader runs it only after a successful parse)
    shape_before = shape_summary(data)
    transform_stage: dict[str, t.Any] = {
        "requested": transform_name or "identity_default",
        "implementation": type(transform).__name__,
        "callback": (
            getattr(transform.on_data, "__name__", None)
            if getattr(transform, "on_data", None) is not None
            else "identity"
        ),
        "ran": True,
        "shape_before_fingerprint": shape_fingerprint(shape_before),
        "shape_before": shape_before,
    }
    try:
        transformed = transform(data)
    except (
        Exception
    ) as exc:  # noqa: BLE001 - diagnostic must record any transform failure
        transform_stage.update(
            {
                "status": "transform_error",
                "error_type": type(exc).__name__,
                "message": str(exc),
            }
        )
        record["stages"]["transform"] = transform_stage
        record["stages"]["validator_input"] = {
            "status": "absent",
            "reason": "transform_failed",
        }
        record["stages"]["validation"] = {
            "status": "not_run",
            "reason": "transform_failed",
        }
        record["overall"] = "transform_error"
        return record
    shape_after = shape_summary(transformed)
    reshape = shape_diff(shape_before, shape_after)
    transform_stage.update(
        {
            "status": "transformed",
            "shape_after_fingerprint": shape_fingerprint(shape_after),
            "shape_changed": bool(reshape),
            "structural_changes": reshape,
            "shape_after": shape_after,
        }
    )
    record["stages"]["transform"] = transform_stage

    # Stage 4+5: the validator and the exact instance it receives
    record["stages"]["validator_input"] = {
        "status": "present",
        "fingerprint": shape_fingerprint(shape_after),
        "shape": shape_after,
        "note": "This is the object passed to validator.iter_errors; pre-transform shape is in stages.transform.shape_before.",
    }
    try:
        loader = BuiltinSchemaLoader(schema_name)
        regex_impl = RegexImplementation(RegexVariantName.nonunicode)
        validator = loader.get_validator(
            display_name,
            transformed if isinstance(transformed, dict) else {},
            FormatOptions(regex_impl=regex_impl),
            regex_impl,
            False,
        )
        errors = list(validator.iter_errors(transformed))
    except Exception as exc:  # noqa: BLE001 - report validator construction failures
        record["stages"]["validation"] = {
            "status": "validator_error",
            "error_type": type(exc).__name__,
            "message": str(exc),
        }
        record["overall"] = "validator_error"
        return record

    if errors:
        top = errors[0]
        deep = top
        try:
            from check_jsonschema.reporter import find_best_deep_match

            deep = find_best_deep_match(top)
        except Exception:  # noqa: BLE001
            pass
        record["stages"]["validation"] = {
            "status": "invalid",
            "top_level_error_count": len(errors),
            "first_top_level": {"path": top.json_path, "keyword": str(top.validator)},
            "best_deep_match": {"path": deep.json_path, "keyword": str(deep.validator)},
            "error_locators": _error_locators(top),
        }
        record["overall"] = "validation_failed"
    else:
        record["stages"]["validation"] = {"status": "valid", "error_count": 0}
        record["overall"] = "valid"
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--route", required=True)
    parser.add_argument("--label", default="")
    parser.add_argument("--source", choices=("file", "stdin"), required=True)
    parser.add_argument("--path", help="input path when --source file")
    parser.add_argument("--default-filetype", default="json")
    parser.add_argument("--force-filetype", default=None)
    parser.add_argument(
        "--transform", default=None, choices=tuple(TRANSFORM_LIBRARY.keys())
    )
    parser.add_argument("--schema", default="vendor.azure-pipelines")
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)

    if args.source == "file":
        if not args.path:
            parser.error("--path is required for --source file")
        with open(args.path, "rb") as fp:
            raw_bytes = fp.read()
        display_name = args.path
    else:
        raw_bytes = sys.stdin.buffer.read()
        display_name = "-"

    trace = trace_delivery(
        route=args.route,
        label=args.label,
        source=args.source,
        display_name=display_name,
        raw_bytes=raw_bytes,
        default_filetype=args.default_filetype,
        force_filetype=args.force_filetype,
        transform_name=args.transform,
        schema_name=args.schema,
    )
    payload = json.dumps(trace, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fp:
            fp.write(payload + "\n")
    else:
        sys.stdout.write(payload + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
