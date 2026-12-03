from __future__ import annotations

import json
import os
import textwrap
import typing as t

import click
import jsonschema

from ..catalog import CUSTOM_SCHEMA_NAMES, SCHEMA_CATALOG
from ..checker import SchemaChecker
from ..formats import KNOWN_FORMATS
from ..instance_loader import InstanceLoader
from ..parsers import SUPPORTED_FILE_FORMATS
from ..regex_variants import RegexImplementation, RegexVariantName
from ..reporter import REPORTER_BY_NAME, Reporter
from ..schema_loader import (
    BuiltinSchemaLoader,
    MetaSchemaLoader,
    SchemaLoader,
    SchemaLoaderBase,
)
from ..transforms import TRANSFORM_LIBRARY
from .param_types import BinaryFileInputParam, CommaDelimitedList, ValidatorClassName
from .parse_result import ParseResult, SchemaLoadingMode

BUILTIN_SCHEMA_NAMES = [f"vendor.{k}" for k in SCHEMA_CATALOG.keys()] + [
    f"custom.{k}" for k in CUSTOM_SCHEMA_NAMES
]
BUILTIN_SCHEMA_CHOICES = (
    BUILTIN_SCHEMA_NAMES + list(SCHEMA_CATALOG.keys()) + CUSTOM_SCHEMA_NAMES
)


def set_color_mode(ctx: click.Context, param: str, value: str) -> None:
    if "NO_COLOR" in os.environ:
        ctx.color = False
    else:
        ctx.color = {
            "auto": None,
            "always": True,
            "never": False,
        }[value]


def pretty_helptext_list(values: list[str] | tuple[str, ...]) -> str:
    return textwrap.indent(
        "\n".join(
            textwrap.wrap(
                ", ".join(values),
                width=75,
                break_long_words=False,
                break_on_hyphens=False,
            ),
        ),
        "    ",
    )


@click.command(
    "check-jsonschema",
    help="""\
Check JSON and YAML files against a JSON Schema.

The schema is specified either with '--schemafile' or with '--builtin-schema'.

'check-jsonschema' supports format checks with appropriate libraries installed,
including the following formats by default:
    date, date-time, email, ipv4, ipv6, regex, uuid

\b
For handling of regexes, there are multiple modes which can be specified with
'--regex-variant':
    default    |  use ECMAScript regex syntax (via regress)
    nonunicode |  use ECMAScript regex syntax, but in non-unicode mode (via regress)
    python     |  use python regex syntax

\b
The '--builtin-schema' flag supports the following schema names:
"""
    + pretty_helptext_list(BUILTIN_SCHEMA_NAMES)
    + """\

\b
The '--disable-formats' flag supports the following formats:
"""
    + pretty_helptext_list(KNOWN_FORMATS),
)
@click.help_option("-h", "--help")
@click.version_option()
@click.option(
    "--schemafile",
    help=(
        "The path to a file containing the JSON Schema to use or an "
        "HTTP(S) URI for the schema. If a remote file is used, "
        "it will be downloaded and cached locally based on mtime. "
        "Use '-' for stdin."
    ),
    metavar="[PATH|URI]",
)
@click.option(
    "--base-uri",
    help=(
        "Override the base URI for the schema. The default behavior is to "
        "follow the behavior specified by the JSON Schema spec, which is to "
        "prefer an explicit '$id' and failover to the retrieval URI."
    ),
)
@click.option(
    "--builtin-schema",
    help="The name of an internal schema to use for '--schemafile'",
    type=click.Choice(BUILTIN_SCHEMA_CHOICES, case_sensitive=False),
    metavar="BUILTIN_SCHEMA_NAME",
)
@click.option(
    "--check-metaschema",
    is_flag=True,
    help=(
        "Instead of validating the instances against a schema, treat each file as a "
        "schema and validate them under their matching metaschemas."
    ),
)
@click.option(
    "--no-cache",
    is_flag=True,
    help="Disable schema caching. Always download remote schemas.",
)
@click.option(
    "--cache-filename", help="Deprecated. This option no longer has any effect."
)
@click.option(
    "--disable-formats",
    multiple=True,
    help=(
        "Disable specific format checks in the schema. "
        "Pass '*' to disable all format checks."
    ),
    type=CommaDelimitedList(choices=("*", *KNOWN_FORMATS)),
    metavar="{*|FORMAT,FORMAT,...}",
)
@click.option(
    "--format-regex",
    hidden=True,
    help="Legacy name for `--regex-variant`.",
    default=None,
    type=click.Choice([x.value for x in RegexVariantName], case_sensitive=False),
)
@click.option(
    "--regex-variant",
    help=(
        "Name of which regex dialect should be used for format checking "
        "and 'pattern' matching."
    ),
    default=None,
    type=click.Choice([x.value for x in RegexVariantName], case_sensitive=False),
)
@click.option(
    "--default-filetype",
    help="A default filetype to assume when a file's type is not detected",
    default="json",
    show_default=True,
    type=click.Choice(SUPPORTED_FILE_FORMATS, case_sensitive=True),
)
@click.option(
    "--force-filetype",
    help="Force a file type to use when parsing instance files",
    type=click.Choice(SUPPORTED_FILE_FORMATS, case_sensitive=True),
)
@click.option(
    "--traceback-mode",
    help=(
        "Set the mode of presentation for error traces. "
        "Defaults to shortened tracebacks."
    ),
    type=click.Choice(("full", "short")),
    default="short",
)
@click.option(
    "--data-transform",
    help=(
        "Select a builtin transform which should be applied to instancefiles before "
        "they are checked."
    ),
    type=click.Choice(tuple(TRANSFORM_LIBRARY.keys())),
)
@click.option(
    "--fill-defaults",
    help=(
        "Autofill 'default' values prior to validation. "
        "This may conflict with certain third-party validators used with "
        "'--validator-class'"
    ),
    is_flag=True,
)
@click.option(
    "--validator-class",
    help=(
        "The fully qualified name of a python validator to use in place of "
        "the 'jsonschema' library validators, in the form of '<package>:<class>'. "
        "The validator must be importable in the same environment where "
        "'check-jsonschema' is run."
    ),
    type=ValidatorClassName(),
)
@click.option(
    "-o",
    "--output-format",
    help="Which output format to use.",
    type=click.Choice(tuple(REPORTER_BY_NAME.keys()), case_sensitive=False),
    default="text",
)
@click.option(
    "--color",
    help="Force or disable colorized output. Defaults to autodetection.",
    default="auto",
    type=click.Choice(("auto", "always", "never")),
    callback=set_color_mode,
    expose_value=False,
)
@click.option(
    "-v",
    "--verbose",
    help=(
        "Increase output verbosity. On validation errors, this may be especially "
        "useful when oneOf or anyOf is used in the schema."
    ),
    count=True,
)
@click.option(
    "-q",
    "--quiet",
    help="Reduce output verbosity",
    count=True,
)
@click.option(
    "--audit-release",
    is_flag=True,
    help=(
        "Check the full group of materials for the selected builtin schema "
        "(main file and every companion resource it uses) against approved "
        "release content. Does not require instance files."
    ),
)
@click.option(
    "--audit-all-builtin",
    is_flag=True,
    help=(
        "Audit every vendored builtin schema as its own material group. "
        "This is the broad release check for all bundled schema materials."
    ),
)
@click.option(
    "--approval-manifest",
    help=(
        "Path to a JSON approval manifest. When omitted, bundled sha256 "
        "sidecars are used as the approved content for builtin schemas."
    ),
    metavar="PATH",
)
@click.argument("instancefiles", required=False, nargs=-1, type=BinaryFileInputParam())
def main(
    *,
    schemafile: str | None,
    builtin_schema: str | None,
    base_uri: str | None,
    check_metaschema: bool,
    no_cache: bool,
    cache_filename: str | None,
    disable_formats: tuple[list[str], ...],
    format_regex: t.Literal["python", "nonunicode", "default"] | None,
    regex_variant: t.Literal["python", "nonunicode", "default"] | None,
    default_filetype: t.Literal["json", "yaml", "toml", "json5"],
    force_filetype: t.Literal["json", "yaml", "toml", "json5"] | None,
    traceback_mode: t.Literal["full", "short"],
    data_transform: t.Literal["azure-pipelines", "gitlab-ci"] | None,
    fill_defaults: bool,
    validator_class: type[jsonschema.protocols.Validator] | None,
    output_format: t.Literal["text", "json"],
    verbose: int,
    quiet: int,
    audit_release: bool,
    audit_all_builtin: bool,
    approval_manifest: str | None,
    instancefiles: tuple[t.BinaryIO, ...],
) -> None:
    args = ParseResult()

    args.set_regex_variant(regex_variant, legacy_opt=format_regex)

    if audit_release or audit_all_builtin:
        _execute_release_audit(
            schemafile=schemafile,
            builtin_schema=builtin_schema,
            check_metaschema=check_metaschema,
            audit_release=audit_release,
            audit_all_builtin=audit_all_builtin,
            approval_manifest=approval_manifest,
            output_format=output_format,
            verbosity=1 + verbose - quiet,
            instancefiles=instancefiles,
        )
        return

    if instancefiles == ():
        raise click.UsageError("at least one instance file must be provided")

    args.set_schema(schemafile, builtin_schema, check_metaschema)
    args.set_validator(validator_class)

    args.base_uri = base_uri
    args.instancefiles = instancefiles

    normalized_disable_formats: tuple[str, ...] = tuple(
        f for sublist in disable_formats for f in sublist
    )
    if "*" in normalized_disable_formats:
        args.disable_all_formats = True
    else:
        args.disable_formats = normalized_disable_formats

    args.disable_cache = no_cache
    args.default_filetype = default_filetype
    args.force_filetype = force_filetype
    args.fill_defaults = fill_defaults
    if data_transform is not None:
        args.data_transform = TRANSFORM_LIBRARY[data_transform]

    # verbosity behavior:
    # - default is 1
    # - count '-v'
    # - subtract count of '-q'
    args.verbosity = 1 + verbose - quiet
    args.traceback_mode = traceback_mode
    args.output_format = output_format

    execute(args)


# separate parsing from execution for simpler mocking for unit tests


def _execute_release_audit(
    *,
    schemafile: str | None,
    builtin_schema: str | None,
    check_metaschema: bool,
    audit_release: bool,
    audit_all_builtin: bool,
    approval_manifest: str | None,
    output_format: str,
    verbosity: int,
    instancefiles: tuple[t.BinaryIO, ...],
) -> None:
    from ..builtin_schemas import NoSuchSchemaError
    from ..builtin_schemas.approval import (
        ApprovalLedger,
        ApprovalManifestError,
        STATUS_APPROVED,
        STATUS_LOCAL,
    )
    from ..builtin_schemas.release_audit import (
        AuditReport,
        audit_all_vendored,
        audit_builtin_group,
        audit_local_group,
    )

    audit_flag = "--audit-all-builtin" if audit_all_builtin else "--audit-release"

    if check_metaschema:
        raise click.UsageError(f"{audit_flag} cannot be combined with --check-metaschema")
    if instancefiles:
        raise click.UsageError(f"{audit_flag} does not accept instance files")

    if audit_all_builtin:
        if schemafile is not None or builtin_schema is not None:
            raise click.UsageError(
                "--audit-all-builtin cannot be combined with --schemafile or "
                "--builtin-schema"
            )
    else:
        mutex = sum(1 if x else 0 for x in (schemafile, builtin_schema))
        if mutex != 1:
            raise click.UsageError(
                "--audit-release requires exactly one of --schemafile or "
                "--builtin-schema"
            )

    ledger: ApprovalLedger | None = None
    if approval_manifest is not None:
        try:
            ledger = ApprovalLedger.from_path(approval_manifest)
        except ApprovalManifestError as err:
            raise click.ClickException(str(err)) from err

    try:
        if audit_all_builtin:
            report = audit_all_vendored(ledger=ledger)
        elif builtin_schema is not None:
            decision = audit_builtin_group(schema_name=builtin_schema, ledger=ledger)
            report = AuditReport(decisions=[decision])
        else:
            assert schemafile is not None
            decision = audit_local_group(schema_path=schemafile, ledger=ledger)
            report = AuditReport(decisions=[decision])
    except NoSuchSchemaError as err:
        raise click.ClickException(str(err)) from err
    except OSError as err:
        raise click.ClickException(f"could not read schema material: {err}") from err

    if output_format.lower() == "json":
        click.echo(json.dumps(report.to_dict(), indent=2, separators=(",", ": ")))
    else:
        _emit_text_audit(report)

    # exit code reflects the release decision:
    # - 0: everything is an approved release (or a local path which is not
    #      release-gated)
    # - 1: any group is not approved / pending / mixed
    if all(
        decision.status in (STATUS_APPROVED, STATUS_LOCAL)
        for decision in report.decisions
    ):
        click.get_current_context().exit(0)
    click.get_current_context().exit(1)


def _emit_text_audit(report: AuditReport) -> None:
    from ..builtin_schemas.approval import (
        STATUS_APPROVED,
        STATUS_LOCAL,
        STATUS_PENDING,
        STATUS_UNAPPROVED,
    )

    style_map = {
        STATUS_APPROVED: ("ok", "green"),
        STATUS_LOCAL: ("local", "blue"),
        STATUS_PENDING: ("pending", "yellow"),
        STATUS_UNAPPROVED: ("unapproved", "red"),
    }

    for decision in report.decisions:
        label, color = style_map.get(decision.status, (decision.status, None))
        click.echo(
            f"{click.style(label, fg=color)} -- release audit for {decision.group} "
            f"(approval path: {decision.approval_path})"
        )
        click.echo(f"  reason: {decision.reason}")
        if decision.matched_releases:
            click.echo(
                "  matched release(s): " + ", ".join(decision.matched_releases)
            )
        click.echo("  materials:")
        for finding in decision.findings:
            material = finding.material
            digest = material.digest[:12] if material.digest else "<unresolved>"
            detail = f" -- {material.detail}" if material.detail else ""
            refby = (
                f" (referenced by {material.referenced_by})"
                if material.referenced_by
                else ""
            )
            click.echo(
                f"    {material.role:9} {material.name}: {digest}"
                f" [{material.origin}]{refby}{detail}"
            )


def build_schema_loader(args: ParseResult) -> SchemaLoaderBase:
    if args.schema_mode == SchemaLoadingMode.metaschema:
        return MetaSchemaLoader(base_uri=args.base_uri)
    elif args.schema_mode == SchemaLoadingMode.builtin:
        assert args.schema_path is not None
        return BuiltinSchemaLoader(args.schema_path, base_uri=args.base_uri)
    elif args.schema_mode == SchemaLoadingMode.filepath:
        assert args.schema_path is not None
        return SchemaLoader(
            args.schema_path,
            disable_cache=args.disable_cache,
            base_uri=args.base_uri,
            validator_class=args.validator_class,
        )
    else:
        raise NotImplementedError("no valid schema option provided")


def build_instance_loader(args: ParseResult) -> InstanceLoader:
    return InstanceLoader(
        args.instancefiles,
        default_filetype=args.default_filetype,
        force_filetype=args.force_filetype,
        data_transform=args.data_transform,
    )


def build_reporter(args: ParseResult) -> Reporter:
    cls = REPORTER_BY_NAME[args.output_format]
    return cls(verbosity=args.verbosity)


def build_checker(args: ParseResult) -> SchemaChecker:
    schema_loader = build_schema_loader(args)
    instance_loader = build_instance_loader(args)
    reporter = build_reporter(args)
    return SchemaChecker(
        schema_loader,
        instance_loader,
        reporter,
        format_opts=args.format_opts,
        regex_impl=RegexImplementation(args.regex_variant),
        traceback_mode=args.traceback_mode,
        fill_defaults=args.fill_defaults,
    )


def execute(args: ParseResult) -> None:
    checker = build_checker(args)
    ret = checker.run()
    click.get_current_context().exit(ret)
