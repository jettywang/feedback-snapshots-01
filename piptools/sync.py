from __future__ import annotations

import collections
import dataclasses
import json
import os
import re
import shutil
import sys
import tempfile
from collections.abc import Iterable, Mapping, ValuesView
from pathlib import Path
from subprocess import run  # nosec
from typing import Any

import click
from pip._internal.models.direct_url import ArchiveInfo, DirectUrl
from pip._internal.req import InstallRequirement
from pip._internal.req.constructors import (
    install_req_from_editable,
    install_req_from_line,
)
from pip._internal.utils.direct_url_helpers import (
    direct_url_as_pep440_direct_reference,
    direct_url_from_link,
)

from ._compat import Distribution, canonicalize_name
from .exceptions import IncompatibleRequirements
from .logging import log
from .utils import (
    flat_map,
    format_requirement,
    get_hashes_from_ireq,
    is_url_requirement,
    key_from_ireq,
    key_from_req,
)

# Parts of the stdlib which may historically have metadata associated.
# This is sourced from pip internals, but copied here for simpler compat.
# These should probably be safe to remove but require some assessment;
# see: https://github.com/pypa/pip/pull/14133#pullrequestreview-4620284449
_STDLIB_PKGS = {"python", "wsgiref", "argparse"}

# similarly, this set is lifted out of pip for a simpler future-facing compatibility
# story
_DEV_PKGS: set[str] = set()
if sys.version_info < (3, 12):  # pragma: <3.12 cover
    # older python build backend inclusions
    _DEV_PKGS |= {"setuptools", "distribute", "wheel"}

PACKAGES_TO_IGNORE = [
    "-markerlib",
    "pip",
    "pip-tools",
    "pip-review",
    "pkg-resources",
    *_STDLIB_PKGS,
    *_DEV_PKGS,
]

PLAN_FORMAT_VERSION = 1


@dataclasses.dataclass(frozen=True)
class Plan:
    """A reviewable description of the changes which a sync would make.

    ``requirements`` is the set of semantically relevant input requirements,
    while ``installed`` is a fingerprint of the target environment.  Keeping
    both allows a later invocation to distinguish harmless requirements-file
    changes from changes which invalidate the approved actions.
    """

    python_executable: str
    requirements: tuple[str, ...]
    installed: tuple[str, ...]
    install: tuple[str, ...]
    uninstall: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "__format__": PLAN_FORMAT_VERSION,
            "python_executable": self.python_executable,
            "requirements": list(self.requirements),
            "installed": list(self.installed),
            "install": list(self.install),
            "uninstall": list(self.uninstall),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Plan:
        if data.get("__format__") != PLAN_FORMAT_VERSION:
            raise ValueError("Unknown pip-sync plan format")
        try:
            return cls(
                python_executable=str(data["python_executable"]),
                requirements=tuple(str(x) for x in data["requirements"]),
                installed=tuple(str(x) for x in data["installed"]),
                install=tuple(str(x) for x in data["install"]),
                uninstall=tuple(str(x) for x in data["uninstall"]),
            )
        except (KeyError, TypeError) as exc:
            raise ValueError("Invalid pip-sync plan") from exc

    @classmethod
    def read(cls, path: str | os.PathLike[str]) -> Plan:
        try:
            with open(path, encoding="utf-8") as plan_file:
                data = json.load(plan_file)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError(f"Invalid pip-sync plan: {path}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"Invalid pip-sync plan: {path}")
        return cls.from_dict(data)

    def write(self, path: str | os.PathLike[str]) -> None:
        path = Path(path)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as plan_file:
            json.dump(self.to_dict(), plan_file, indent=2, sort_keys=True)
            plan_file.write("\n")
        os.replace(plan_file.name, path)


def _canonical_requirement_line(ireq: InstallRequirement) -> str:
    """Return a stable line which can be shown and parsed again later."""
    return format_requirement(ireq, hashes=get_hashes_from_ireq(ireq))


def _hashes_from_line(line: str) -> dict[str, list[str]]:
    """Extract hash options from a canonical requirement line."""
    hashes: dict[str, list[str]] = collections.defaultdict(list)
    for algorithm, digest in re.findall(r"--hash=([a-z0-9]+):([0-9a-f]+)", line):
        hashes[algorithm].append(digest)
    return dict(hashes)


def requirement_from_plan_line(line: str) -> InstallRequirement:
    """Reconstruct a requirement from a line stored in a plan."""
    requirement_line = line.split(" \\\n", 1)[0]
    hash_options = _hashes_from_line(line)
    if requirement_line.startswith("-e "):
        return install_req_from_editable(
            requirement_line[3:], hash_options=hash_options
        )
    return install_req_from_line(requirement_line, hash_options=hash_options)


def _plan_requirement_lines(
    requirements: Iterable[InstallRequirement],
) -> tuple[str, ...]:
    """Return canonical, order-independent lines for the plan inputs.

    Requirements are already merged and only marker-matching entries matter.
    The source file layout, comments, and ordering are therefore irrelevant.
    """
    return tuple(
        sorted(
            _canonical_requirement_line(ireq)
            for ireq in requirements
            if ireq.match_markers()
        )
    )


def _installed_distribution_fingerprint(dist: Distribution) -> str:
    """Describe one installed distribution without relying on its repr."""
    data: dict[str, Any] = {
        "name": canonicalize_name(dist.key),
        "version": dist.version,
    }
    if dist.direct_url is not None:
        data["direct_url"] = dist.direct_url.to_dict()
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def _plan_installed_lines(installed: Iterable[Distribution]) -> tuple[str, ...]:
    """Fingerprint the distributions actually present in the target environment."""
    return tuple(
        sorted(_installed_distribution_fingerprint(dist) for dist in installed)
    )


def build_plan(
    python_executable: str,
    requirements: Iterable[InstallRequirement],
    installed: Iterable[Distribution],
) -> Plan:
    """Build the reviewable plan for the current environment."""
    requirements = tuple(requirements)
    installed = tuple(installed)
    to_install, to_uninstall = diff(requirements, installed)
    return Plan(
        python_executable=_resolve_executable(python_executable),
        requirements=_plan_requirement_lines(requirements),
        installed=_plan_installed_lines(installed),
        install=tuple(sorted(_canonical_requirement_line(ireq) for ireq in to_install)),
        uninstall=tuple(sorted(to_uninstall)),
    )


def _resolve_executable(python_executable: str) -> str:
    """Resolve a command name or path to an absolute interpreter path."""
    resolved = shutil.which(python_executable) or python_executable
    return os.path.abspath(os.path.expanduser(resolved))


def _normalized_executable(python_executable: str) -> str:
    """Return a stable identity for a target interpreter.

    Symlinks and relative paths are resolved so that the same interpreter
    specified as an alias in the preview and apply steps compares equal.
    """
    resolved = shutil.which(python_executable) or python_executable
    resolved = os.path.realpath(os.path.expanduser(resolved))
    return os.path.normcase(resolved)


def _format_difference(
    label: str, approved: Iterable[str], current: Iterable[str]
) -> list[str]:
    approved_values = set(approved)
    current_values = set(current)
    added = sorted(current_values - approved_values)
    removed = sorted(approved_values - current_values)
    reasons = []
    if added:
        reasons.append(f"{label} added since approval: " + ", ".join(added))
    if removed:
        reasons.append(f"{label} removed since approval: " + ", ".join(removed))
    return reasons


def plan_mismatches(approved: Plan, current: Plan) -> list[str]:
    """Explain why an approved plan does not apply to the current environment.

    Requirement file comments, ordering, and equivalent formatting are not
    considered: both plans are built from normalized requirement and
    distribution descriptions.  The target interpreter, installed
    distributions, and input requirements must identify the same environment,
    the install actions must be identical, and the current environment must
    not require any uninstall which was not approved.

    An approved uninstall which is no longer needed is not a mismatch: the
    approved plan may still execute it, and pip treats it as a no-op.
    """
    reasons: list[str] = []

    if _normalized_executable(approved.python_executable) != _normalized_executable(
        current.python_executable
    ):
        reasons.append(
            "target interpreter changed: approved "
            f"{approved.python_executable!r}, current {current.python_executable!r}"
        )

    reasons.extend(
        _format_difference(
            "input requirements", approved.requirements, current.requirements
        )
    )
    reasons.extend(
        _format_difference(
            "installed distributions", approved.installed, current.installed
        )
    )
    reasons.extend(
        _format_difference("install actions", approved.install, current.install)
    )

    added_uninstalls = sorted(set(current.uninstall) - set(approved.uninstall))
    if added_uninstalls:
        reasons.append(
            "uninstall actions added since approval: " + ", ".join(added_uninstalls)
        )

    return reasons


def dependency_tree(
    installed_keys: Mapping[str, Distribution], root_key: str
) -> set[str]:
    """Calculate the dependency tree for a package.

    Return a collection of all of the package's dependencies.
    Uses a DFS traversal algorithm.

    ``installed_keys`` should be a {key: requirement} mapping, e.g.
    {'django': from_line('django==1.8')}
    :param root_key: the key to return the dependency tree for
    :type root_key: str
    """
    dependencies = set()
    queue: collections.deque[Distribution] = collections.deque()

    if root_key in installed_keys:
        dep = installed_keys[root_key]
        queue.append(dep)

    while queue:
        v = queue.popleft()
        key = canonicalize_name(v.key)
        if key in dependencies:
            continue

        dependencies.add(key)

        for dep_specifier in v.requires:
            dep_name = key_from_req(dep_specifier)
            if dep_name in installed_keys:
                dep = installed_keys[dep_name]

                if dep_specifier.specifier.contains(dep.version):
                    queue.append(dep)

    return dependencies


def get_dists_to_ignore(installed: Iterable[Distribution]) -> list[str]:
    """Return a collection of package names to ignore by ``pip-sync``.

    Based on the currently installed environment.  For example, when pip-tools
    is installed in the local environment, it should be ignored, including all
    of its dependencies (e.g. click).  When pip-tools is not installed
    locally, click should also be installed/uninstalled depending on the given
    requirements.
    """
    installed_keys = {canonicalize_name(r.key): r for r in installed}
    return list(
        flat_map(lambda req: dependency_tree(installed_keys, req), PACKAGES_TO_IGNORE)
    )


def merge(
    requirements: Iterable[InstallRequirement], ignore_conflicts: bool
) -> ValuesView[InstallRequirement]:
    by_key: dict[str, InstallRequirement] = {}

    for ireq in requirements:
        # Limitation: URL requirements are merged by precise string match, so
        # "file:///example.zip#egg=example", "file:///example.zip", and
        # "example==1.0" will not merge with each other
        if ireq.match_markers():
            key = key_from_ireq(ireq)

            if not ignore_conflicts:
                existing_ireq = by_key.get(key)
                if existing_ireq:
                    # NOTE: We check equality here since we can assume that the
                    # requirements are all pinned
                    if (
                        ireq.req
                        and existing_ireq.req
                        and ireq.specifier != existing_ireq.specifier
                    ):
                        raise IncompatibleRequirements(ireq, existing_ireq)

            # TODO: Always pick the largest specifier in case of a conflict
            by_key[key] = ireq
    return by_key.values()


def diff_key_from_ireq(ireq: InstallRequirement) -> str:
    """Calculate key for comparing a compiled requirement with installed modules.

    For URL requirements, only provide a useful key if the url includes
    a hash, e.g. #sha1=..., in any of the supported hash algorithms.
    Otherwise return ``ireq.link`` so the key will not match and the package will
    reinstall. Reinstall is necessary to ensure that packages will reinstall
    if the contents at the URL have changed but the version has not.
    """
    if is_url_requirement(ireq):
        if getattr(ireq.req, "name", None) and ireq.link.has_hash:
            return str(
                direct_url_as_pep440_direct_reference(
                    direct_url_from_link(ireq.link), ireq.req.name
                )
            )
        # TODO: Also support VCS and editable installs.
        return str(ireq.link)
    return key_from_ireq(ireq)


def diff_key_from_req(req: Distribution) -> str:
    """Get a unique key for the requirement."""
    key = canonicalize_name(req.key)
    if req.direct_url and _direct_url_has_archive_hash(req.direct_url):
        key = direct_url_as_pep440_direct_reference(req.direct_url, key)
    # TODO: Also support VCS and editable installs.
    return key


def _direct_url_has_archive_hash(direct_url: DirectUrl) -> bool:
    info = getattr(direct_url, "archive_info", None) or getattr(
        direct_url, "info", None
    )
    if not isinstance(info, ArchiveInfo):
        return False
    return bool(getattr(info, "hashes", None) or getattr(info, "hash", None))


def diff(
    compiled_requirements: Iterable[InstallRequirement],
    installed_dists: Iterable[Distribution],
) -> tuple[set[InstallRequirement], set[str]]:
    """Calculate which packages should be installed or uninstalled.

    Compared are the compiled requirements and a list of currently
    installed modules.
    """
    requirements_lut = {diff_key_from_ireq(r): r for r in compiled_requirements}

    satisfied = set()  # holds keys
    to_install = set()  # holds InstallRequirement objects
    to_uninstall = set()  # holds keys

    pkgs_to_ignore = get_dists_to_ignore(installed_dists)
    for dist in installed_dists:
        key = diff_key_from_req(dist)
        if key not in requirements_lut or not requirements_lut[key].match_markers():
            to_uninstall.add(key)
        elif requirements_lut[key].specifier.contains(dist.version):
            satisfied.add(key)

    for key, requirement in requirements_lut.items():
        if key not in satisfied and requirement.match_markers():
            to_install.add(requirement)

    # Make sure to not uninstall any packages that should be ignored
    ignored_pkgs = set(pkgs_to_ignore)
    to_uninstall = {
        key
        for key in to_uninstall
        if canonicalize_name(key.partition("@")[0].strip()) not in ignored_pkgs
    }

    return (to_install, to_uninstall)


@dataclasses.dataclass
class SyncReceipt:
    """Machine-readable summary of what a sync planned and actually issued."""

    plan_matched: bool = True
    planned: list[str] = dataclasses.field(default_factory=list)
    issued: list[str] = dataclasses.field(default_factory=list)
    failed: str | None = None
    not_performed: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_matched": self.plan_matched,
            "planned": list(self.planned),
            "issued": list(self.issued),
            "failed": self.failed,
            "not_performed": list(self.not_performed),
        }


def sync(
    to_install: Iterable[InstallRequirement],
    to_uninstall: Iterable[InstallRequirement | str],
    dry_run: bool = False,
    install_flags: list[str] | None = None,
    ask: bool = False,
    python_executable: str | None = None,
    *,
    approved_plan: Plan | None = None,
    current_plan: Plan | None = None,
    receipt: SyncReceipt | None = None,
) -> int:
    """Install and uninstall the given sets of modules.

    ``approved_plan`` may be supplied by an earlier preview run.  When it is,
    ``current_plan`` describes the environment and inputs at execution time;
    any mismatch is reported and no subprocess is started.
    """
    exit_code = 0

    python_executable = python_executable or sys.executable

    if approved_plan is not None:
        if current_plan is None:
            raise ValueError("current_plan is required when approving a plan")
        if receipt is not None:
            receipt.planned = [
                *(f"uninstall {pkg}" for pkg in approved_plan.uninstall),
                *(f"install {line}" for line in approved_plan.install),
            ]
        mismatches = plan_mismatches(approved_plan, current_plan)
        if mismatches:
            if receipt is not None:
                receipt.plan_matched = False
                receipt.not_performed = list(receipt.planned)
            log.error("The approved plan no longer matches this environment:")
            for reason in mismatches:
                log.error(f"  {reason}")
            log.error("No changes were made; generate a new plan and approve it first.")
            return 2

        # Execute exactly the actions which were reviewed, rather than
        # recalculating them from the (possibly changed) merged inputs.
        to_uninstall = approved_plan.uninstall
        to_install = {
            requirement_from_plan_line(line) for line in approved_plan.install
        }
    elif receipt is not None:
        receipt.planned = [
            *(f"uninstall {pkg}" for pkg in sorted(str(p) for p in to_uninstall)),
            *(
                f"install {_canonical_requirement_line(ireq)}"
                for ireq in sorted(to_install, key=key_from_ireq)
            ),
        ]

    if not to_uninstall and not to_install:
        log.info("Everything up-to-date", err=False)
        return exit_code

    pip_flags = []
    if log.verbosity < 0:
        pip_flags += ["-q"]

    if ask:
        dry_run = True

    if dry_run:
        if to_uninstall:
            click.echo("Would uninstall:")
            for pkg in sorted(to_uninstall):
                click.echo(f"  {pkg}")

        if to_install:
            click.echo("Would install:")
            for ireq in sorted(to_install, key=key_from_ireq):
                click.echo(f"  {format_requirement(ireq)}")

        exit_code = 1

    if ask and click.confirm("Would you like to proceed with these changes?"):
        dry_run = False
        exit_code = 0

    if not dry_run:
        completed: list[str] = []

        def _run(
            command: list[str],
            description: str,
            actions: Iterable[str] | None = None,
        ) -> int:
            action_list = list(actions) if actions is not None else [description]
            try:
                run(command, check=True)  # nosec
            except Exception:
                log.error("Sync failed; actions issued during this run:")
                if completed:
                    for action in completed:
                        log.error(f"  completed: {action}")
                else:
                    log.error("  completed: none")
                log.error(f"  failed: {description}")
                log.error(
                    "The environment may have changed; generate a new plan "
                    "and approve it before retrying."
                )
                if receipt is not None:
                    receipt.failed = description
                    receipt.not_performed = [
                        action for action in receipt.planned if action not in completed
                    ]
                return 1
            completed.extend(action_list)
            if receipt is not None:
                receipt.issued.extend(action_list)
            return 0

        if to_uninstall:
            sorted_uninstalls = sorted(str(pkg) for pkg in to_uninstall)
            uninstall_command = [
                python_executable,
                "-m",
                "pip",
                "uninstall",
                "-y",
                *pip_flags,
                *sorted_uninstalls,
            ]
            failure = _run(
                uninstall_command,
                "uninstall " + ", ".join(sorted_uninstalls),
                [f"uninstall {pkg}" for pkg in sorted_uninstalls],
            )
            if failure:
                return failure

        if to_install:
            if install_flags is None:
                install_flags = []
            # prepare requirement lines
            req_lines_ireqs = sorted(to_install, key=key_from_ireq)
            req_lines = []
            for ireq in req_lines_ireqs:
                ireq_hashes = get_hashes_from_ireq(ireq)
                req_lines.append(format_requirement(ireq, hashes=ireq_hashes))

            # save requirement lines to a temporary file
            tmp_req_file = tempfile.NamedTemporaryFile(mode="wt", delete=False)
            tmp_req_file.write("\n".join(req_lines))
            tmp_req_file.close()

            try:
                install_command = [
                    python_executable,
                    "-m",
                    "pip",
                    "install",
                    "-r",
                    tmp_req_file.name,
                    *pip_flags,
                    *install_flags,
                ]
                failure = _run(
                    install_command,
                    "install from " + tmp_req_file.name,
                    [
                        f"install {_canonical_requirement_line(ireq)}"
                        for ireq in req_lines_ireqs
                    ],
                )
            finally:
                os.unlink(tmp_req_file.name)
            if failure:
                return failure

    return exit_code
