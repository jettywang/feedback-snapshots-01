from __future__ import annotations

import contextlib
import io
import json
import shlex
import sys
import typing as _t
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import click

from ..review import SCHEMA_VERSION
from . import options


REVIEW_EPILOG = """\b
Examples:
\b
    Review two traces produced by pip-compile:
    $ pip-compile-review --trace app-a.json --trace app-b.json
\b
    Emit machine-readable output for approval automation:
    $ pip-compile-review --trace app-a.json --trace app-b.json --json
"""


@dataclass
class ApplicationReview:
    path: Path
    application: str
    source_files: list[str]
    command: str
    lock_text: str
    pin_text: str
    pin_digest: str
    written_digest: str
    pins: list[dict[str, _t.Any]]
    declarations: list[dict[str, _t.Any]]
    existing_pins: list[dict[str, _t.Any]]
    metadata: dict[str, _t.Any]
    anchor: str = ""


def _dataclass_from_trace(path: Path, data: dict[str, _t.Any]) -> ApplicationReview:
    lock = data.get("lock", {})
    return ApplicationReview(
        path=path,
        application=data.get("application", path.stem),
        source_files=list(data.get("source_files", [])),
        command=data.get("command", ""),
        lock_text=lock.get("written_text") or "",
        pin_text=lock.get("pin_text") or "",
        pin_digest=lock.get("sha256") or "",
        written_digest=lock.get("written_sha256") or "",
        pins=list(lock.get("pins", [])),
        declarations=list(data.get("declarations", [])),
        existing_pins=list(data.get("existing_pins", [])),
        metadata=dict(data.get("compile_metadata", {})),
        anchor=data.get("application_dir", ""),
    )


def _load_trace(path: Path) -> ApplicationReview:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise click.FileError(
            filename=str(path), hint=f"Could not read trace: {exc}"
        ) from exc
    except ValueError as exc:
        raise click.FileError(
            filename=str(path), hint=f"Could not parse trace: {exc}"
        ) from exc

    version = data.get("schema_version")
    if version != SCHEMA_VERSION:
        raise click.ClickException(
            f"{path}: unsupported review trace schema {version!r}; "
            f"expected {SCHEMA_VERSION}."
        )
    try:
        return _dataclass_from_trace(path, data)
    except (KeyError, TypeError) as exc:
        raise click.ClickException(
            f"{path}: malformed review trace ({exc})."
        ) from exc


def _short_digest(value: str) -> str:
    return value[:12] if value else "<none>"


def _condition_text(declaration: dict[str, _t.Any]) -> str:
    condition = declaration.get("condition", {})
    marker = condition.get("marker")
    matched = condition.get("marker_matched", True)
    extras = condition.get("extras_requested", [])
    if marker is None:
        text = "always"
    else:
        text = marker
    if extras:
        text = f"{text}; extras={','.join(extras)}"
    if not matched:
        text = f"{text} [marker did not match]"
    duplicates = condition.get("duplicate_declarations")
    if duplicates and len(duplicates) > 1:
        text = f"{text} [duplicate entries: {', '.join(duplicates)}]"
    return text


def _role_label(declaration: dict[str, _t.Any]) -> str:
    role = declaration.get("role") or (
        "constraint" if declaration.get("constraint") else "root-requirement"
    )
    if role == "existing-pin":
        return "SEED"
    if declaration.get("constraint"):
        return "CONSTRAINT"
    return "ROOT"


def _status_text(effective: dict[str, _t.Any]) -> str:
    status = effective.get("status", "unknown")
    pin = effective.get("pin")
    if pin:
        return f"{status} -> {pin['name']}=={pin['version']}"
    return status


def _entry_identity(
    declaration: dict[str, _t.Any],
) -> tuple[str, str, str] | None:
    """Return (kind, path, content digest) for a shareable constraint entry."""
    origin = declaration.get("entry_point", {})
    if not declaration.get("constraint"):
        return None
    if origin.get("kind") not in {"constraint-file", "source-file", "option"}:
        return None
    kind = origin.get("kind", "")
    path = str(origin.get("path") or origin.get("entry") or "")
    digest = str(origin.get("content_sha256") or "")
    return kind, path, digest


def _entry_label(kind: str, path: str, digest: str) -> str:
    if digest:
        return f"{path} sha256:{_short_digest(digest)} ({kind})"
    return f"{path} ({kind})"


def _entry_path_and_digest(label: str) -> tuple[str, str]:
    """Recover the path and content digest from a rendered entry label."""
    prefix = label.rsplit(" (", 1)[0]
    path, separator, digest = prefix.partition(" sha256:")
    return path, (digest if separator else "")


def _shared_constraints(
    apps: list[ApplicationReview],
) -> dict[str, list[tuple[ApplicationReview, list[dict[str, _t.Any]]]]]:
    shared: dict[str, list[tuple[ApplicationReview, list[dict[str, _t.Any]]]]] = (
        defaultdict(list)
    )
    for app in apps:
        for declaration in [*app.declarations, *app.existing_pins]:
            identity = _entry_identity(declaration)
            if identity is None:
                continue
            kind, path, digest = identity
            label = _entry_label(kind, path, digest)
            shared[label].append((app, declaration))
    return shared


def _coverage(
    entries: list[tuple[ApplicationReview, list[dict[str, _t.Any]]]]
) -> tuple[list[str], list[str]]:
    """Return covered and inert application names for one shared entry."""
    applied: list[str] = []
    inert: list[str] = []
    for app, declaration in entries:
        effective = declaration.get("effective", {})
        is_applied = bool(effective.get("applied")) or bool(
            effective.get("pin_used_declaration")
        )
        if is_applied:
            applied.append(app.application)
        else:
            inert.append(app.application)
    return applied, inert


def _analytics(apps: list[ApplicationReview]) -> dict[str, _t.Any]:
    by_digest: dict[str, list[str]] = defaultdict(list)
    for app in apps:
        by_digest[app.pin_digest].append(app.application)

    shared: dict[str, _t.Any] = {}
    for label, entries in _shared_constraints(apps).items():
        names = [app.application for app, _ in entries]
        applied, inert = _coverage(entries)
        shared[label] = {
            "applications_with_entry": sorted(set(names)),
            "applications_covered": sorted(set(applied)),
            "applications_with_inert_entry": sorted(set(inert)),
        }

    duplicates = {
        digest: names for digest, names in by_digest.items() if len(names) > 1
    }
    return {
        "lock_text_groups": [
            {"sha256": digest, "applications": names}
            for digest, names in sorted(by_digest.items())
        ],
        "identical_lock_text": sorted(
            names for names in duplicates.values() for names in names
        ),
        "shared_constraints": shared,
    }


def _build_lines(
    apps: list[ApplicationReview], analytics: dict[str, _t.Any]
) -> list[str]:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        _print_lock_section(apps, analytics)
        _print_effective_section(apps)
        _print_shared_section(apps)
        _print_verify_section(apps, analytics)
    return buffer.getvalue().rstrip("\n").splitlines()


def render_report_text(
    apps: list[ApplicationReview] | list[dict[str, _t.Any]]
) -> str:
    """Render the review view as text, for sidecar reports or the CLI."""
    if apps and isinstance(apps[0], dict):
        normalized = [
            _dataclass_from_trace(Path("<trace>"), trace) for trace in apps
        ]
    else:
        normalized = _t.cast(list[ApplicationReview], apps)
    analytics = _analytics(normalized)
    return "\n".join(_build_lines(normalized, analytics)) + "\n"


def _print_lock_section(
    apps: list[ApplicationReview], analytics: dict[str, _t.Any]
) -> None:
    click.echo("Lock file text")
    click.echo("--------------")
    for app in apps:
        written = (
            f"sha256:{_short_digest(app.written_digest)}"
            if app.written_digest
            else "<not written>"
        )
        click.echo(
            f"{app.application}  written {written}  "
            f"pins sha256:{_short_digest(app.pin_digest)}  "
            f"{len(app.pins)} pin(s)"
        )
    if len(apps) == 1:
        click.echo("single application; no cross-application pin comparison.")
    elif analytics["identical_lock_text"]:
        names = analytics["identical_lock_text"]
        click.echo(
            "warning: identical normalized pin text across "
            + ", ".join(names)
            + "; identical text does not imply identical effective scope."
        )
        written_digests = {app.written_digest for app in apps if app.written_digest}
        if len(written_digests) > 1:
            click.echo(
                "note: written files differ (command/header/annotation), but the "
                "pin lines are identical."
            )
    else:
        click.echo("normalized pin text differs across applications.")
    click.echo()


def _print_effective_section(apps: list[ApplicationReview]) -> None:
    click.echo("Effective scope")
    click.echo("---------------")
    for app in apps:
        click.echo(f"{app.application}")
        if not app.declarations and not app.existing_pins:
            click.echo("  (no declarations recorded)")
        for declaration in [*app.declarations, *app.existing_pins]:
            effective = declaration.get("effective", {})
            origin = declaration.get("entry_point", {})
            click.echo(
                "  "
                f"{_role_label(declaration):<10} "
                f"{declaration.get('requirement', declaration.get('name')):<28} "
                f"{_status_text(effective)}"
            )
            click.echo(f"      entry: {origin.get('entry', '<unknown>')}")
            click.echo(f"      condition: {_condition_text(declaration)}")
            if origin.get("config_file"):
                click.echo(f"      config: {origin['config_file']}")
            if effective.get("explanation"):
                click.echo(f"      reason: {effective['explanation']}")
        click.echo()


def _verification_command(app: ApplicationReview, shared_path: str) -> str:
    command = app.command or f"pip-compile {shlex.join(app.source_files)}"
    if app.anchor:
        background = f"cd {shlex.quote(app.anchor)} && "
    else:
        background = ""
    return (
        f"{background}{command} -c {shlex.quote(shared_path)} "
        f"--review-trace {shlex.quote(str(app.path))} "
        f"--review-application {shlex.quote(app.application)}"
    )


def _print_shared_section(apps: list[ApplicationReview]) -> None:
    shared = _shared_constraints(apps)
    click.echo("Shared constraint coverage")
    click.echo("-------------------------")
    if not shared:
        click.echo("no constraint entries were recorded.")
        click.echo()
        return

    app_names = [app.application for app in apps]
    names_by_entry: dict[tuple[str, str], set[str]] = {}
    for label, entries in shared.items():
        identity = _entry_path_and_digest(label)
        names_by_entry.setdefault(identity, set()).update(
            app.application for app, _ in entries
        )
    for label, entries in shared.items():
        path, digest = _entry_path_and_digest(label)
        same_entry_apps = names_by_entry[(path, digest)]
        applied, inert = _coverage(entries)
        click.echo(label)
        click.echo(
            f"  applications with this entry: "
            f"{', '.join(sorted(same_entry_apps))}"
        )
        click.echo(f"  covered: {', '.join(applied) if applied else '<none>'}")
        if inert:
            click.echo(f"  present but not applied: {', '.join(inert)}")
        absent = [
            name for name in app_names if name not in applied and name not in inert
        ]
        if absent:
            click.echo(f"  not in scope: {', '.join(absent)}")
        if len(applied) == 1 and len(apps) > 1:
            click.echo(
                f"  warning: only {applied[0]} is actually covered by this entry; "
                "identical pin text elsewhere does not inherit it."
            )
            for other in apps:
                if other.application in applied:
                    continue
                if other.application in same_entry_apps:
                    click.echo(
                        f"  {other.application} also has this entry but it was not "
                        "applied; check its trace condition and resolved pin."
                    )
                click.echo(f"  verify {other.application}:")
                click.echo(f"    {_verification_command(other, path)}")
                click.echo(
                    "    then run pip-compile-review on the fresh trace and confirm "
                    "the declaration is absent or marked inert/inactive."
                )
        click.echo()


def _print_verify_section(
    apps: list[ApplicationReview], analytics: dict[str, _t.Any]
) -> None:
    click.echo("How to verify the remaining applications")
    click.echo("---------------------------------------")
    identical = analytics["identical_lock_text"]
    for app in apps:
        if not identical:
            continue
        inactive = [
            declaration
            for declaration in [*app.declarations, *app.existing_pins]
            if not declaration.get("effective", {}).get("applied")
        ]
        if not inactive:
            click.echo(f"  {app.application}: all recorded declarations are applied.")
            continue
        click.echo(f"  {app.application}:")
        for declaration in inactive:
            origin = declaration.get("entry_point", {})
            click.echo(
                f"    {declaration.get('requirement')} -> "
                f"{declaration.get('effective', {}).get('status')} "
                f"({origin.get('entry', '<unknown>')})"
            )
        click.echo(
            "    re-run the compile with the proposed shared constraint and a "
            "fresh --review-trace, then run pip-compile-review on the traces and "
            "compare pin text with effective status."
        )


@click.command(name="pip-compile-review", epilog=REVIEW_EPILOG)
@options.help_option(epilog=REVIEW_EPILOG)
@options.version
@click.option(
    "--trace",
    "trace_files",
    multiple=True,
    type=click.Path(exists=True, dir_okay=False, readable=True, path_type=Path),
    help="Review trace JSON emitted by pip-compile --review-trace; may be repeated.",
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Emit the release review as JSON instead of text.",
)
@click.option(
    "--fail-on-uncovered",
    is_flag=True,
    default=False,
    help="Exit with status 2 if a shared constraint covers only some applications.",
)
def cli(
    trace_files: tuple[Path, ...],
    as_json: bool,
    fail_on_uncovered: bool,
) -> None:
    """Render a release-review view from pip-compile traces.

    The view reports lock file text separately from the effective scope of
    every declaration, including which application each constraint entry
    actually reaches.
    """
    if not trace_files:
        raise click.UsageError("at least one --trace is required")
    apps = [_load_trace(path) for path in trace_files]
    analytics = _analytics(apps)

    if as_json:
        click.echo(
            json.dumps(
                {
                    "schema_version": SCHEMA_VERSION,
                    "applications": [app.application for app in apps],
                    "lock_text_groups": analytics["lock_text_groups"],
                    "identical_lock_text": analytics["identical_lock_text"],
                    "shared_constraints": analytics["shared_constraints"],
                    "applications_detail": [
                        {
                            "application": app.application,
                            "trace": str(app.path),
                            "lock": {
                                "pin_text": app.pin_text,
                                "sha256": app.pin_digest,
                                "written_sha256": app.written_digest,
                                "written_text": app.lock_text,
                            },
                            "declarations": [
                                {
                                    "requirement": declaration.get("requirement"),
                                    "role": declaration.get("role"),
                                    "condition": declaration.get("condition"),
                                    "entry_point": declaration.get("entry_point"),
                                    "effective": declaration.get("effective"),
                                }
                                for declaration in [
                                    *app.declarations,
                                    *app.existing_pins,
                                ]
                            ],
                        }
                        for app in apps
                    ],
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        _print_lock_section(apps, analytics)
        _print_effective_section(apps)
        _print_shared_section(apps)
        _print_verify_section(apps, analytics)

    if fail_on_uncovered and any(
        len(data["applications_covered"]) < len(apps)
        for data in analytics["shared_constraints"].values()
    ):
        sys.exit(2)
