from __future__ import annotations

import itertools
import os
import shlex
import sys
import typing as _t
from pathlib import Path

import click
from build import BuildBackendException
from pip._internal.exceptions import DistributionNotFound
from pip._internal.req import InstallRequirement
from pip._internal.utils.misc import redact_auth_from_url

from .._compat import (
    _click_compat,
    canonicalize_name,
    parse_requirements,
    tempfile_compat,
)
from .._internal import _pip_api
from ..build import ProjectMetadata, build_project_metadata
from ..cache import DependencyCache
from ..exceptions import NoCandidateFound, PipToolsError
from ..logging import log
from ..repositories import LocalRequirementsRepository, PyPIRepository
from ..repositories.base import BaseRepository
from ..patch import (
    PatchReport,
    PatchRequest,
    build_patch_report,
    write_patch_report,
)
from ..resolver import BacktrackingResolver, LegacyResolver
from ..utils import (
    dedup,
    drop_extras,
    is_pinned_requirement,
    key_from_ireq,
)
from ..writer import OutputWriter
from . import options
from ._deprecations import filter_deprecated_pip_args
from .options import BuildTargetT

DEFAULT_REQUIREMENTS_FILES = (
    "requirements.in",
    "setup.py",
    "pyproject.toml",
    "setup.cfg",
)
DEFAULT_REQUIREMENTS_FILE = "requirements.in"
DEFAULT_REQUIREMENTS_OUTPUT_FILE = "requirements.txt"
METADATA_FILENAMES = frozenset({"setup.py", "setup.cfg", "pyproject.toml"})


def _conflicts_from_no_candidate(
    error: NoCandidateFound,
) -> list[tuple[str, str | None]]:
    """Turn the legacy resolver's no-candidate error into conflict pairs."""
    conflicts: list[tuple[str, str | None]] = []
    for source_ireq in getattr(error.ireq, "_source_ireqs", ()):
        parent = source_ireq.comes_from
        if isinstance(parent, InstallRequirement):
            parent_text = f"{parent.name}=={next(iter(parent.specifier)).version}"
        elif parent is None:
            parent_text = None
        else:
            parent_text = str(parent)
        conflicts.append((str(source_ireq.req), parent_text))
    return conflicts


def _determine_linesep(
    strategy: str = "preserve", filenames: tuple[str, ...] = ()
) -> str:
    """
    Determine and return linesep string for OutputWriter to use.

    Valid strategies: "LF", "CRLF", "native", "preserve"
    When preserving, files are checked in order for existing newlines.
    """
    if strategy == "preserve":
        for fname in filenames:
            try:
                with open(fname, "rb") as existing_file:
                    existing_text = existing_file.read()
            except FileNotFoundError:
                continue
            if b"\r\n" in existing_text:
                strategy = "CRLF"
                break
            elif b"\n" in existing_text:
                strategy = "LF"
                break
    return {
        "native": os.linesep,
        "LF": "\n",
        "CRLF": "\r\n",
        "preserve": "\n",
    }[strategy]


COMPILE_EPILOG = """\b
Examples:
\b
    Compile requirements.in to requirements.txt:
    $ pip-compile
\b
    Upgrade all packages to their latest versions:
    $ pip-compile --upgrade
\b
    Upgrade specific packages:
    $ pip-compile -P django -P requests
\b
    Include package hashes for extra security:
    $ pip-compile --generate-hashes
\b
    Compile with optional extras:
    $ pip-compile --extra dev pyproject.toml
"""


@click.command(name="pip-compile")
@click.pass_context
@options.help_option(epilog=COMPILE_EPILOG)
@options.version
@options.color
@options.verbose
@options.quiet
@options.dry_run
@options.pre
@options.rebuild
@options.extra
@options.all_extras
@options.find_links
@options.index_url
@options.no_index
@options.extra_index_url
@options.cert
@options.client_cert
@options.trusted_host
@options.uploaded_prior_to
@options.header
@options.emit_trusted_host
@options.annotate
@options.annotation_style
@options.upgrade
@options.upgrade_package
@options.patch
@options.patch_allow
@options.patch_report
@options.output_file
@options.newline
@options.allow_unsafe
@options.strip_extras
@options.generate_hashes
@options.reuse_hashes
@options.max_rounds
@options.src_files
@options.build_isolation
@options.emit_find_links
@options.cache_dir
@options.pip_args
@options.resolver
@options.emit_index_url
@options.emit_options
@options.unsafe_package
@options.config
@options.no_config
@options.constraint
@options.build_deps_for
@options.all_build_deps
@options.only_build_deps
def cli(
    ctx: click.Context,
    verbose: int,
    quiet: int,
    dry_run: bool,
    pre: bool,
    rebuild: bool,
    extras: tuple[str, ...],
    all_extras: bool,
    find_links: tuple[str, ...],
    index_url: str,
    no_index: bool,
    extra_index_url: tuple[str, ...],
    cert: str | None,
    client_cert: str | None,
    trusted_host: tuple[str, ...],
    uploaded_prior_to: str | None,
    header: bool,
    emit_trusted_host: bool,
    annotate: bool,
    annotation_style: str,
    upgrade: bool,
    upgrade_packages: tuple[str, ...],
    patch_requirements: tuple[str, ...],
    patch_allow_packages: tuple[str, ...],
    patch_report: str | None,
    output_file: _t.BinaryIO | None,
    newline: str,
    allow_unsafe: bool,
    strip_extras: bool | None,
    generate_hashes: bool,
    reuse_hashes: bool,
    src_files: tuple[str, ...],
    max_rounds: int,
    build_isolation: bool,
    emit_find_links: bool,
    cache_dir: str,
    pip_args_str: str | None,
    resolver_name: str,
    emit_index_url: bool,
    emit_options: bool,
    unsafe_package: tuple[str, ...],
    config: Path | None,
    no_config: bool,
    constraint: tuple[str, ...],
    build_deps_targets: tuple[BuildTargetT, ...],
    all_build_deps: bool,
    only_build_deps: bool,
) -> None:
    """
    Compile requirements.txt from source files.

    Valid sources are requirements.in, pyproject.toml, setup.cfg,
    or setup.py specs.
    """
    log.verbosity = verbose - quiet

    # NOTE: On older `click` versions, `src_files` is not populated automatically from
    # NOTE: config, so it has to be done explicitly here. These align with older Python
    # NOTE: support, so the entire block is marked with a version pragma.
    if (
        not src_files and ctx.default_map and "src_files" in ctx.default_map
    ):  # pragma: <=3.9 cover
        src_files = ctx.default_map["src_files"]

    if all_build_deps and build_deps_targets:
        raise click.BadParameter(
            "--build-deps-for has no effect when used with --all-build-deps"
        )
    elif all_build_deps:
        build_deps_targets = options.ALL_BUILD_TARGETS

    if only_build_deps and not build_deps_targets:
        raise click.BadParameter(
            "--only-build-deps requires either --build-deps-for or --all-build-deps"
        )
    if only_build_deps and (extras or all_extras):
        raise click.BadParameter(
            "--only-build-deps cannot be used with any of --extra, --all-extras"
        )

    if len(src_files) == 0:
        for file_path in DEFAULT_REQUIREMENTS_FILES:
            if os.path.exists(file_path):
                src_files = (file_path,)
                break
        else:
            raise click.BadParameter(
                (
                    "If you do not specify an input file, the default is one of: {}"
                ).format(", ".join(DEFAULT_REQUIREMENTS_FILES))
            )

    if all_extras and extras:
        msg = "--extra has no effect when used with --all-extras"
        raise click.BadParameter(msg)

    if not output_file:
        # An output file must be provided for stdin
        if src_files == ("-",):
            raise click.BadParameter("--output-file is required if input is from stdin")
        # Use default requirements output file if there is a setup.py the source file
        elif os.path.basename(src_files[0]) in METADATA_FILENAMES:
            file_name = os.path.join(
                os.path.dirname(src_files[0]), DEFAULT_REQUIREMENTS_OUTPUT_FILE
            )
        # An output file must be provided if there are multiple source files
        elif len(src_files) > 1:
            raise click.BadParameter(
                "--output-file is required if two or more input files are given."
            )
        # Otherwise derive the output file from the source file
        else:
            base_name = src_files[0].rsplit(".", 1)[0]
            file_name = base_name + ".txt"

        output_file = _click_compat.open_output_file(ctx, file_name)

    if output_file.name != "-" and output_file.name in src_files:
        raise click.BadArgumentUsage(
            f"input and output filenames must not be matched: {output_file.name}"
        )

    if config:
        log.debug(f"Using pip-tools configuration defaults found in '{config!s}'.")

    if resolver_name == "legacy":
        log.warning(
            "WARNING: the legacy dependency resolver is deprecated and will be removed"
            " in future versions of pip-tools."
        )

    ###
    # Setup
    ###

    if patch_requirements and upgrade:
        raise click.BadParameter(
            "--upgrade cannot be used with --patch; use --patch-allow to approve "
            "individual pin changes instead"
        )
    if patch_allow_packages and not patch_requirements:
        raise click.BadParameter("--patch-allow requires at least one --patch")
    if patch_report is not None and not patch_requirements:
        raise click.BadParameter("--patch-report requires at least one --patch")

    patch_requests: list[PatchRequest] = []
    patch_keys: set[str] = set()
    skipped_patches: list[tuple[str, str]] = []
    for patch_spec in patch_requirements:
        patch_ireq = _pip_api.create_install_requirement_from_line(patch_spec)
        if patch_ireq.name is None or patch_ireq.editable or patch_ireq.link:
            raise click.BadParameter(
                f"--patch expects a named package requirement, got {patch_spec!r}"
            )
        if not patch_ireq.match_markers():
            skipped_patches.append(
                (
                    patch_spec,
                    f"environment marker {patch_ireq.markers} does not match",
                )
            )
            continue
        patch_requests.append(PatchRequest(raw=patch_spec, ireq=patch_ireq))
        patch_keys.add(key_from_ireq(patch_ireq))

    patch_allow_keys = {canonicalize_name(name) for name in patch_allow_packages}

    discardable_existing_keys: set[str] = set()
    excluded_from_existing_keys: set[str] = set()

    right_args = shlex.split(pip_args_str or "")
    pip_args = []
    for link in find_links:
        pip_args.extend(["-f", link])
    if index_url:
        pip_args.extend(["-i", index_url])
    if no_index:
        pip_args.extend(["--no-index"])
    for extra_index in extra_index_url:
        pip_args.extend(["--extra-index-url", extra_index])
    if cert:
        pip_args.extend(["--cert", cert])
    if client_cert:
        pip_args.extend(["--client-cert", client_cert])
    if pre:
        pip_args.extend(["--pre"])
    for host in trusted_host:
        pip_args.extend(["--trusted-host", host])
    if uploaded_prior_to:
        pip_args.extend(["--uploaded-prior-to", uploaded_prior_to])
    if not build_isolation:
        pip_args.append("--no-build-isolation")
    if resolver_name == "legacy":
        pip_args.extend(["--use-deprecated", "legacy-resolver"])
    if resolver_name == "backtracking" and cache_dir:
        pip_args.extend(["--cache-dir", cache_dir])
    pip_args.extend(right_args)
    pip_args = filter_deprecated_pip_args(pip_args)

    repository: BaseRepository
    repository = PyPIRepository(pip_args, cache_dir=cache_dir)

    # Parse all constraints coming from --upgrade-package/-P
    upgrade_reqs_gen = (
        _pip_api.create_install_requirement_from_line(pkg) for pkg in upgrade_packages
    )
    upgrade_install_reqs = {
        key_from_ireq(install_req): install_req for install_req in upgrade_reqs_gen
    }

    if patch_requests:
        # These pins are allowed to move. On the backtracking resolver the old
        # pin is still seeded first and only discarded when the graph demands
        # it. The legacy resolver has no retry loop, so they must not be seeded
        # there at all.
        discardable_existing_keys = (
            patch_keys | patch_allow_keys | set(upgrade_install_reqs)
        )
        if resolver_name == "legacy":
            excluded_from_existing_keys = discardable_existing_keys
        else:
            excluded_from_existing_keys = set(upgrade_install_reqs)
    else:
        excluded_from_existing_keys = set(upgrade_install_reqs)

    # Exclude packages from --upgrade-package/-P from the existing constraints
    existing_pins = {}
    original_pins: dict[str, InstallRequirement] = {}

    # Proxy with a LocalRequirementsRepository if --upgrade is not specified
    # (= default invocation)
    output_file_exists = os.path.exists(output_file.name)
    if not upgrade and output_file_exists:
        output_file_is_empty = os.path.getsize(output_file.name) == 0
        if upgrade_install_reqs and output_file_is_empty:
            log.warning(
                f"WARNING: the output file {output_file.name} exists but is empty. "
                "Pip-tools cannot upgrade only specific packages (using -P/--upgrade-package) "
                "without an existing pin file to provide constraints. "
                "This often occurs if you redirect standard output to your output file, "
                "as any existing content is truncated."
            )

        # Use a temporary repository to ensure outdated(removed) options from
        # existing requirements.txt wouldn't get into the current repository.
        tmp_repository = PyPIRepository(pip_args, cache_dir=cache_dir)
        ireqs = parse_requirements(
            output_file.name,
            finder=tmp_repository.finder,
            session=tmp_repository.session,
            options=tmp_repository.options,
        )

        for ireq in filter(is_pinned_requirement, ireqs):
            key = key_from_ireq(ireq)
            original_pins[key] = ireq
            if key not in excluded_from_existing_keys:
                existing_pins[key] = ireq
        repository = LocalRequirementsRepository(
            existing_pins, repository, reuse_hashes=reuse_hashes
        )
    elif not upgrade and patch_requests:
        log.warning(
            f"WARNING: the output file {output_file.name} does not exist. "
            "Patch planning cannot report changes against a previous lock; "
            "the full dependency graph will be resolved."
        )

    ###
    # Parsing/collecting initial requirements
    ###

    constraints: list[InstallRequirement] = []
    setup_file_found = False
    for src_file in src_files:
        is_setup_file = os.path.basename(src_file) in METADATA_FILENAMES
        if not is_setup_file and build_deps_targets:
            msg = (
                "--build-deps-for and --all-build-deps can be used only with the "
                "setup.py, setup.cfg and pyproject.toml specs."
            )
            raise click.BadParameter(msg)

        if src_file == "-":
            # pip requires filenames and not files. Since we want to support
            # piping from stdin, we need to briefly save the input from stdin
            # to a temporary file and have pip read that.
            with tempfile_compat.named_temp_file() as tmpfile:
                tmpfile.write(sys.stdin.read())
                tmpfile.flush()
                reqs = list(
                    parse_requirements(
                        tmpfile.name,
                        finder=repository.finder,
                        session=repository.session,
                        options=repository.options,
                        comes_from_stdin=True,
                    )
                )
            constraints.extend(reqs)
        elif is_setup_file:
            setup_file_found = True
            try:
                metadata = build_project_metadata(
                    src_file=Path(src_file),
                    build_targets=build_deps_targets,
                    upgrade_packages=upgrade_packages,
                    attempt_static_parse=not bool(build_deps_targets),
                    isolated=build_isolation,
                    quiet=log.verbosity <= 0,
                )
            except BuildBackendException as e:
                log.error(str(e))
                log.error(f"Failed to parse {os.path.abspath(src_file)}")
                sys.exit(2)

            if not only_build_deps:
                constraints.extend(metadata.requirements)
                if all_extras:
                    extras += metadata.extras
            if build_deps_targets:
                assert isinstance(metadata, ProjectMetadata)
                constraints.extend(metadata.build_requirements)
        else:
            constraints.extend(
                parse_requirements(
                    src_file,
                    finder=repository.finder,
                    session=repository.session,
                    options=repository.options,
                )
            )

    # Parse all constraints from `--constraint` files
    for filename in constraint:
        constraints.extend(
            parse_requirements(
                filename,
                constraint=True,
                finder=repository.finder,
                options=repository.options,
                session=repository.session,
            )
        )

    if upgrade_packages:
        with tempfile_compat.named_temp_file() as constraints_file:
            constraints_file.write("\n".join(upgrade_packages))
            constraints_file.flush()
            reqs = list(
                parse_requirements(
                    constraints_file.name,
                    finder=repository.finder,
                    session=repository.session,
                    options=repository.options,
                    constraint=True,
                )
            )
            for req in reqs:
                req.comes_from = None
        constraints.extend(reqs)

    extras = tuple(itertools.chain.from_iterable(ex.split(",") for ex in extras))

    if extras and not setup_file_found:
        msg = "--extra has effect only with setup.py and PEP-517 input formats"
        raise click.BadParameter(msg)

    primary_packages = {
        key_from_ireq(ireq) for ireq in constraints if not ireq.constraint
    }

    constraints.extend(
        ireq for key, ireq in upgrade_install_reqs.items() if key in primary_packages
    )

    constraints = [req for req in constraints if req.match_markers(extras)]
    for req in constraints:
        drop_extras(req)

    for patch_request in patch_requests:
        if patch_request.name not in primary_packages:
            log.debug(
                f"Patch target {patch_request.raw} is not a direct requirement; "
                "the constraint will apply only if it appears in the graph."
            )

    patch_constraints = [
        _pip_api.copy_install_requirement(request.ireq, constraint=True)
        for request in patch_requests
    ]
    for patch_constraint in patch_constraints:
        patch_constraint.comes_from = None
        # The marker was already evaluated as a gate in this environment. Do not
        # copy it onto unrelated output pins in the compiled lock file.
        patch_constraint.markers = None
        if patch_constraint.req is not None:
            patch_constraint.req.marker = None
    constraints.extend(patch_constraints)

    patch_mode = bool(patch_requests)
    discardable_keys = discardable_existing_keys if patch_mode else None

    if repository.finder.index_urls:
        log.debug("Using indexes:")
        with log.indentation():
            for index_url in dedup(repository.finder.index_urls):
                log.debug(redact_auth_from_url(index_url))
    else:
        log.debug("Ignoring indexes.")

    if repository.finder.find_links:
        log.debug("")
        log.debug("Using links:")
        with log.indentation():
            for find_link in dedup(repository.finder.find_links):
                log.debug(redact_auth_from_url(find_link))

    unsafe_package = tuple(canonicalize_name(pkg_name) for pkg_name in unsafe_package)

    resolver_cls = LegacyResolver if resolver_name == "legacy" else BacktrackingResolver
    discarded_constraints: list[tuple[InstallRequirement, str]] = []
    resolution_error: str | None = None
    resolution_conflicts: list[tuple[str, str | None]] = []
    report: PatchReport | None = None
    try:
        resolver = resolver_cls(
            constraints=constraints,
            existing_constraints=existing_pins,
            repository=repository,
            prereleases=(
                pre or _pip_api.finder_allows_all_prereleases(repository.finder)
            ),
            cache=DependencyCache(cache_dir),
            clear_caches=rebuild,
            allow_unsafe=allow_unsafe,
            unsafe_packages=set(unsafe_package),
            discardable_keys=discardable_keys,
        )
        results = resolver.resolve(max_rounds=max_rounds)
        hashes = resolver.resolve_hashes(results) if generate_hashes else None
        discarded_constraints = list(
            getattr(resolver, "discarded_existing_constraints", ())
        )
    except NoCandidateFound as e:
        if resolver_cls == LegacyResolver:  # pragma: no branch
            log.error(
                "Using legacy resolver. "
                "Consider using backtracking resolver with "
                "`--resolver=backtracking`."
            )

        if not patch_mode:
            log.error(str(e))
            sys.exit(2)
        resolution_error = str(e)
        resolution_conflicts = _conflicts_from_no_candidate(e)
        results = None
        hashes = None
    except PipToolsError as e:
        if not patch_mode:
            log.error(str(e))
            sys.exit(2)
        resolution_error = str(e)
        resolution_conflicts = list(getattr(resolver, "resolution_conflicts", ()))
        results = None
        hashes = None
    except DistributionNotFound as e:
        if not patch_mode:
            raise
        resolution_error = str(e)
        resolution_conflicts = list(getattr(resolver, "resolution_conflicts", ()))
        results = None
        hashes = None

    if patch_requests or patch_report is not None:
        report = build_patch_report(
            requested=patch_requests,
            skipped=skipped_patches,
            original_pins=original_pins,
            results=results,
            direct_keys=primary_packages,
            patch_keys=patch_keys,
            approved_keys=patch_allow_keys,
            upgrade_keys=upgrade_install_reqs.keys(),
            discarded=discarded_constraints,
            resolution_error=resolution_error,
            conflicts=resolution_conflicts,
        )

    if patch_report is not None:
        assert report is not None
        preserved = not report.complete or dry_run
        write_patch_report(
            Path(patch_report),
            report,
            output_file=output_file.name,
            preserved=preserved,
        )

    if report is not None and (report.requested or report.skipped):
        log.info(report.format_human(output_file.name, preserved=not report.complete))
        if not report.complete:
            log.error(
                "Patch plan could not be applied; the existing output file was "
                f"left unchanged: {output_file.name}"
            )
            sys.exit(2)

    log.debug("")

    if strip_extras is None:
        strip_extras = False
        log.warning(
            "WARNING: --strip-extras is becoming the default "
            "in version 8.0.0. To silence this warning, "
            "either use --strip-extras to opt into the new default "
            "or use --no-strip-extras to retain the existing behavior."
        )

    linesep = _determine_linesep(
        strategy=newline, filenames=(output_file.name, *src_files)
    )

    ##
    # Output
    ##

    writer = OutputWriter(
        output_file,
        click_ctx=ctx,
        dry_run=dry_run,
        emit_header=header,
        emit_index_url=emit_index_url,
        emit_trusted_host=emit_trusted_host,
        annotate=annotate,
        annotation_style=annotation_style,
        strip_extras=strip_extras,
        default_index_url=repository.DEFAULT_INDEX_URL,
        index_urls=repository.finder.index_urls,
        trusted_hosts=repository.finder.trusted_hosts,
        format_control=repository.finder.format_control,
        linesep=linesep,
        allow_unsafe=allow_unsafe,
        find_links=repository.finder.find_links,
        emit_find_links=emit_find_links,
        emit_options=emit_options,
    )
    writer.write(
        results=results,
        unsafe_packages=resolver.unsafe_packages,
        unsafe_requirements=resolver.unsafe_constraints,
        markers={
            key_from_ireq(ireq): ireq.markers for ireq in constraints if ireq.markers
        },
        hashes=hashes,
    )

    if dry_run:
        log.info("Dry-run, so nothing updated.")
