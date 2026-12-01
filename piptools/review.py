from __future__ import annotations

import hashlib
import json
import os
import re
import typing as _t
from dataclasses import asdict, dataclass
from pathlib import Path

from click.core import ParameterSource
from pip._internal.req import InstallRequirement
from pip._vendor.packaging.markers import default_environment
from pip._vendor.packaging.specifiers import SpecifierSet

from .utils import format_requirement, is_pinned_requirement, key_from_ireq

SCHEMA_VERSION = 1
TRACE_ENV = "PIP_TOOLS_REVIEW_TRACE"
APPLICATION_ENV = "PIP_TOOLS_REVIEW_APPLICATION"

_COMES_FROM_RE = re.compile(r"^-([cr]) (.*?) \(line (\d+)\)$")


@dataclass(frozen=True)
class Origin:
    """Where a requirement entered the compile pipeline."""

    kind: str
    role: str
    entry: str
    option: str | None = None
    path: str | None = None
    line: int | None = None
    source_file: str | None = None
    config_file: str | None = None
    config_key: str | None = None
    content_sha256: str | None = None
    detail: str | None = None

    def as_dict(self) -> dict[str, _t.Any]:
        return asdict(self)


def file_digest(path: str | None) -> str | None:
    """Return a SHA-256 digest for a readable local file, else ``None``."""
    if not path or path == "-":
        return None
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return None
    return hashlib.sha256(raw).hexdigest()


def describe_parameter_source(source: ParameterSource | None) -> str:
    """Turn a click parameter source into a stable review label."""
    if source == ParameterSource.COMMANDLINE:
        return "command-line"
    if source == ParameterSource.ENVIRONMENT:
        return "environment"
    if source == ParameterSource.DEFAULT_MAP:
        return "config"
    if source == ParameterSource.PROMPT:
        return "prompt"
    return "default"


def tag_requirement(ireq: InstallRequirement, origin: Origin) -> InstallRequirement:
    """Attach provenance to an initial requirement before resolution."""
    ireq._piptools_review_origin = origin  # type: ignore[attr-defined]
    return ireq


def get_origin(ireq: InstallRequirement) -> Origin:
    """Return the recorded origin, or an explicit fallback for derived requirements."""
    origin = getattr(ireq, "_piptools_review_origin", None)
    if isinstance(origin, Origin):
        return origin
    return Origin(
        kind="derived",
        role="transitive-requirement",
        entry="derived during resolution",
    )


def attach_declaration(
    ireq: InstallRequirement, declaration: dict[str, _t.Any]
) -> InstallRequirement:
    """Record the pre-filter snapshot on a requirement for the final trace."""
    ireq._piptools_review_declaration = declaration  # type: ignore[attr-defined]
    return ireq


def _split_comes_from(comes_from: _t.Any) -> tuple[str | None, str | None, int | None]:
    if not isinstance(comes_from, str):
        return None, None, None
    match = _COMES_FROM_RE.match(comes_from)
    if match is None:
        return None, None, None
    flag, path, line = match.groups()
    return flag, path, int(line)


def source_file_origin(
    ireq: InstallRequirement,
    src_file: str,
    file_source: str,
    config_file: str | None,
    *,
    stdin: bool = False,
    stdin_sha256: str | None = None,
) -> Origin:
    """Build provenance for a requirement read from a source file."""
    role = "constraint" if ireq.constraint else "root-requirement"
    flag, path, line = _split_comes_from(ireq.comes_from)
    if flag == "c":
        return Origin(
            kind="source-file",
            role="constraint",
            entry=f"{src_file} (-c {path} line {line})",
            path=path,
            line=line,
            source_file=src_file,
            config_file=config_file,
            content_sha256=file_digest(path),
            detail=(
                "constraint file referenced from the source file"
                if not stdin
                else "constraint file referenced from stdin"
            ),
        )
    if flag == "r":
        return Origin(
            kind="source-file",
            role=role,
            entry=f"{src_file} (-r {path} line {line})",
            path=path,
            line=line,
            source_file=src_file,
            config_file=config_file,
            content_sha256=file_digest(path),
            detail="requirements file referenced from the source file",
        )
    return Origin(
        kind="source-file",
        role=role,
        entry=("stdin" if stdin else f"source file {src_file}"),
        path=("-" if stdin else src_file),
        source_file=src_file,
        config_file=config_file,
        content_sha256=(stdin_sha256 if stdin else file_digest(src_file)),
        detail=f"source supplied by {file_source}",
    )


def constraint_file_origin(
    filename: str,
    parameter_source: str,
    config_file: str | None,
    ireq: InstallRequirement,
) -> Origin:
    """Build provenance for a constraint file passed via an option or config."""
    _, path, line = _split_comes_from(ireq.comes_from)
    if parameter_source == "config":
        entry = (
            f"config key 'constraint' in {config_file or '<unknown config>'}"
            f" -> {filename}"
        )
    else:
        entry = f"command line --constraint {filename}"
    return Origin(
        kind="constraint-file",
        role="constraint",
        entry=entry,
        option="--constraint",
        path=path or filename,
        line=line,
        config_file=config_file,
        config_key=("constraint" if parameter_source == "config" else None),
        content_sha256=file_digest(filename),
        detail=(
            f"constraint file supplied by {parameter_source}; "
            "its lines are the applied entry point"
        ),
    )


def project_declaration_origin(
    src_file: str,
    *,
    is_build_requirement: bool,
    config_file: str | None,
) -> Origin:
    """Build provenance for a dependency declared in project metadata."""
    suffix = (
        "build-system requirement" if is_build_requirement else "project dependency"
    )
    return Origin(
        kind="project-declaration",
        role="root-requirement",
        entry=f"project declaration in {src_file} ({suffix})",
        path=src_file,
        config_file=config_file,
        content_sha256=file_digest(src_file),
        detail="metadata read from setup.py/setup.cfg/pyproject.toml",
    )


def upgrade_option_origin(package: str) -> Origin:
    return Origin(
        kind="option",
        role="constraint",
        entry=f"command line --upgrade-package {package}",
        option="--upgrade-package",
        path=package,
        detail="upgrade package constraint supplied as an option",
    )


def existing_lock_origin(output_file: str, ireq: InstallRequirement) -> Origin:
    return Origin(
        kind="existing-lock",
        role="existing-pin",
        entry=f"existing lock file {output_file}",
        path=output_file,
        line=None,
        detail=f"seed pin {format_requirement(ireq)}",
    )


def build_declarations(
    requirements: _t.Iterable[InstallRequirement],
    extras: tuple[str, ...],
) -> list[dict[str, _t.Any]]:
    """Snapshot every input requirement before marker filtering mutates it."""
    declarations: list[dict[str, _t.Any]] = []
    for ireq in requirements:
        origin = get_origin(ireq)
        if ireq.markers is not None:
            matched = ireq.match_markers(extras)
            marker = str(ireq.markers)
        else:
            matched = True
            marker = None
        declaration = {
            "name": key_from_ireq(ireq),
            "requirement": format_requirement(ireq),
            "constraint": ireq.constraint,
            "specifier": str(ireq.specifier),
            "extras": sorted(ireq.extras),
            "condition": {
                "marker": marker,
                "marker_matched": matched,
                "extras_requested": list(extras),
            },
            "entry_point": origin.as_dict(),
        }
        attach_declaration(ireq, declaration)
        declarations.append(declaration)

    _annotate_duplicate_entries(declarations)
    return declarations


def _condition_signature(declaration: dict[str, _t.Any]) -> str:
    return json.dumps(
        {
            "name": declaration["name"],
            "specifier": declaration["specifier"],
            "requirement": declaration["requirement"],
            "marker": declaration["condition"].get("marker"),
        },
        sort_keys=True,
    )


def _annotate_duplicate_entries(declarations: list[dict[str, _t.Any]]) -> None:
    """Flag declarations whose condition text is identical but whose entry differs."""
    groups: dict[str, list[dict[str, _t.Any]]] = {}
    for declaration in declarations:
        groups.setdefault(_condition_signature(declaration), []).append(declaration)
    for group in groups.values():
        if len(group) < 2:
            continue
        entries = {declaration["entry_point"]["entry"] for declaration in group}
        if len(entries) < 2:
            continue
        for declaration in group:
            declaration["condition"]["duplicate_declarations"] = sorted(entries)
            declaration["condition"]["duplicate_warning"] = (
                "identical requirement text arrived through different entries"
            )


def build_existing_pin_declarations(
    existing_pins: _t.Mapping[str, InstallRequirement],
    output_file: str,
) -> list[dict[str, _t.Any]]:
    declarations = []
    for ireq in existing_pins.values():
        declarations.append(
            {
                "name": key_from_ireq(ireq),
                "requirement": format_requirement(ireq),
                "constraint": True,
                "specifier": str(ireq.specifier),
                "extras": sorted(ireq.extras),
                "condition": {
                    "marker": None,
                    "marker_matched": True,
                    "extras_requested": [],
                },
                "entry_point": existing_lock_origin(output_file, ireq).as_dict(),
            }
        )
    return declarations


def _declaration_id(declaration: dict[str, _t.Any]) -> str:
    entry = declaration.get("entry_point", {})
    return "|".join(
        str(value)
        for value in (
            declaration.get("name"),
            entry.get("kind"),
            entry.get("entry"),
            entry.get("line"),
        )
    )


def _version_from_requirement(ireq: InstallRequirement) -> str | None:
    if is_pinned_requirement(ireq):
        return next(iter(ireq.specifier)).version
    return None


def _pin_record(ireq: InstallRequirement) -> dict[str, _t.Any]:
    sources = []
    declaration_ids = []
    for source in getattr(ireq, "_source_ireqs", [ireq]):
        sources.append(
            {
                "requirement": format_requirement(source),
                "entry_point": get_origin(source).as_dict(),
                "comes_from": (
                    source.comes_from
                    if isinstance(source.comes_from, str)
                    else None
                ),
            }
        )
    if not sources and isinstance(ireq.comes_from, str):
        sources.append({"comes_from": ireq.comes_from})
    for declaration in getattr(ireq, "_piptools_review_declarations", []):
        declaration_ids.append(_declaration_id(declaration))
    return {
        "name": key_from_ireq(ireq),
        "version": _version_from_requirement(ireq),
        "requirement": format_requirement(ireq),
        "sources": sources,
        "declaration_ids": declaration_ids,
        "required_by": sorted(getattr(ireq, "_required_by", set())),
    }


def _apply_effect(
    declaration: dict[str, _t.Any],
    pin: dict[str, _t.Any] | None,
    *,
    role: str | None = None,
) -> dict[str, _t.Any]:
    result = dict(declaration)
    entry = result["entry_point"]
    condition = result["condition"]
    role = role or result.get("role") or (
        "constraint" if result["constraint"] else "root-requirement"
    )
    pin_summary = None
    if pin is not None:
        pin_summary = {"name": pin["name"], "version": pin["version"]}

    if not condition["marker_matched"]:
        status = "inactive-condition"
        explanation = (
            "The declared marker did not match the requested extras/environment, "
            "so this entry was not passed to the resolver."
        )
    elif pin is None:
        if result["constraint"]:
            status = "inert-no-pin"
            explanation = (
                "The package is not selected by this application at all. The "
                "constraint is syntactically present but cannot change any pin."
            )
        else:
            status = "unresolved"
            explanation = "No pin was produced for this requirement."
    elif role == "existing-pin":
        if pin["version"] == result["specifier"].removeprefix("=="):
            status = "applied-seed"
            explanation = "The existing lock pin was reused by the resolver."
        else:
            status = "superseded"
            explanation = "The existing lock pin did not survive resolution."
    elif result["constraint"]:
        try:
            applicable = SpecifierSet(result["specifier"]).contains(
                pin["version"], prereleases=True
            ) if pin["version"] else True
        except Exception:  # pragma: no cover - defensive for unusual URLs
            applicable = True
        if applicable:
            status = "applied"
            explanation = (
                "The resolved version satisfies this declaration; the pin "
                "inherited this entry (see pin provenance)."
            )
        else:
            status = "conflict-not-applied"
            explanation = (
                "The resolved version does not satisfy this declaration; the "
                "entry did not gate the final pin."
            )
    else:
        status = "applied-root"
        explanation = "A direct requirement for this application produced a pin."

    result["role"] = role
    result["effective"] = {
        "status": status,
        "applied": status in {"applied", "applied-root", "applied-seed"},
        "pin": pin_summary,
        "explanation": explanation,
        "entry_point_kind": entry["kind"],
    }
    return result


def _pin_text(pins: _t.Iterable[dict[str, _t.Any]]) -> str:
    """Render the canonical pin lines used to compare lock text."""
    lines = [pin.get("requirement") or pin["name"] for pin in pins]
    return "\n".join(lines)


def build_trace(
    *,
    application: str,
    application_dir: str,
    source_files: list[str],
    output_file: str,
    lock_text: str | None,
    results: _t.Iterable[InstallRequirement],
    unsafe_requirements: _t.Iterable[InstallRequirement],
    declarations: list[dict[str, _t.Any]],
    existing_pins: list[dict[str, _t.Any]],
    command: str,
    compile_metadata: dict[str, _t.Any],
) -> dict[str, _t.Any]:
    """Build the trace consumed by ``pip-compile-review``."""
    pins = [_pin_record(ireq) for ireq in sorted(results, key=key_from_ireq)]
    unsafe_pins = [
        _pin_record(ireq) for ireq in sorted(unsafe_requirements, key=key_from_ireq)
    ]
    pins_by_name = {pin["name"]: pin for pin in [*pins, *unsafe_pins]}
    matched_pins = {
        _declaration_id(declaration): pins_by_name.get(declaration["name"])
        for declaration in declarations
    }
    effective_declarations = []
    for declaration in declarations:
        pin = matched_pins.get(_declaration_id(declaration))
        record = _apply_effect(declaration, pin)
        source_pin_ids = {
            pid
            for pin in ([*pins, *unsafe_pins])
            for pid in pin.get("declaration_ids", [])
        }
        inherited = _declaration_id(declaration) in source_pin_ids
        record["effective"]["pin_used_declaration"] = inherited
        if record["effective"]["status"] == "applied" and not inherited:
            record["effective"]["status"] = "covered-by-coincidence"
            record["effective"]["explanation"] = (
                "The resolved version happens to satisfy this declaration, but "
                "the pin did not inherit this entry as a source; another entry "
                "produced the same pin."
            )
        effective_declarations.append(record)
    source_pin_ids = {
        pid for pin in ([*pins, *unsafe_pins]) for pid in pin.get("declaration_ids", [])
    }
    effective_existing = [
        _apply_effect(
            declaration, pins_by_name.get(declaration["name"]), role="existing-pin"
        )
        for declaration in existing_pins
    ]
    for declaration in effective_existing:
        inherited = _declaration_id(declaration) in source_pin_ids
        declaration["effective"]["pin_used_declaration"] = inherited
        if declaration["effective"]["status"] == "applied-seed" and not inherited:
            declaration["effective"]["status"] = "seed-satisfied"
            declaration["effective"]["explanation"] = (
                "The existing pin has the same version as the resolved pin; "
                "the resolver reused the seed's value even where provenance "
                "names a different source."
            )
    pin_text = _pin_text(pins)
    unsafe_pin_text = _pin_text(unsafe_pins)
    lock = {
        "path": output_file,
        "sha256": hashlib.sha256(pin_text.encode("utf-8")).hexdigest(),
        "pin_text": pin_text,
        "unsafe_pin_text": unsafe_pin_text,
        "written_sha256": (
            hashlib.sha256(lock_text.encode("utf-8")).hexdigest()
            if lock_text is not None
            else None
        ),
        "written_text": lock_text,
        "pins": pins,
        "unsafe_pins": unsafe_pins,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "application": application,
        "application_dir": application_dir,
        "source_files": source_files,
        "command": command,
        "compile_metadata": compile_metadata,
        "environment": {
            key: value
            for key, value in default_environment().items()
            if key
            in {
                "implementation_name",
                "python_version",
                "python_full_version",
                "platform_system",
                "platform_machine",
                "sys_platform",
            }
        },
        "lock": lock,
        "declarations": effective_declarations,
        "existing_pins": effective_existing,
    }


def write_trace_if_requested(
    *,
    application_dir: str,
    source_files: list[str],
    output_file: str,
    lock_text: str | None,
    results: _t.Iterable[InstallRequirement],
    unsafe_requirements: _t.Iterable[InstallRequirement],
    declarations: list[dict[str, _t.Any]],
    existing_pins: list[dict[str, _t.Any]],
    command: str,
    compile_metadata: dict[str, _t.Any],
    trace_path: str | None = None,
    application: str | None = None,
    report_path: str | None = None,
) -> None:
    """Write a trace (and optional text report) when review was requested."""
    trace_path = trace_path or os.environ.get(TRACE_ENV)
    if not trace_path:
        return
    application = (
        application
        or os.environ.get(APPLICATION_ENV)
        or output_file
    )
    trace = build_trace(
        application=application,
        application_dir=application_dir,
        source_files=source_files,
        output_file=output_file,
        lock_text=lock_text,
        results=results,
        unsafe_requirements=unsafe_requirements,
        declarations=declarations,
        existing_pins=existing_pins,
        command=command,
        compile_metadata=compile_metadata,
    )
    Path(trace_path).write_text(json.dumps(trace, indent=2, sort_keys=True) + "\n")
    if report_path:
        from .scripts.review import render_report_text

        Path(report_path).write_text(render_report_text([trace]))
