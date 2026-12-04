"""
Read-only ownership and readability inspection for lock markers.

Deployment baseline reports need to answer whether a lock marker in a shared directory belongs to the current
node. The usual way to check with this library -- constructing and acquiring a :class:`~filelock.SoftFileLock` --
does not stay read-only: acquisition can create the marker, wait on a live holder, and its stale-recovery path can
exchange or remove a marker it judges abandoned. This module never acquires a lock and never creates, replaces or
removes a marker. It only performs ``lstat``/read opens and applies the same host and process-generation identity
rules as the lock protocols.

The verdict is deliberately conservative. A PID number is only unique while that process lives; after a restart the
same number can identify a different process generation. When the recorded host, liveness or start token cannot
establish the same generation, the finding is reported as awaiting review with an explicit reason instead of being
treated as a confirmed holder or a reclaimable stale lock.

Run ``python -m filelock.diagnose PATH [PATH ...] [--json]`` for the command line entry point.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Final, Literal, NamedTuple

from filelock._identity import describe_host_name, host_name, process_alive, process_start_token
from filelock._soft import parse_lock_holder, parse_marker, read_lock_file

if TYPE_CHECKING:
    from collections.abc import Sequence
    from typing import Any

__all__ = [
    "BaselineReport",
    "OwnershipFinding",
    "ProcessProbe",
    "Verdict",
    "build_report",
    "inspect_path",
    "main",
    "render_text",
    "system_probe",
]

#: Stable verdict tokens consumed by baseline reports and automation.
Verdict = Literal[
    "absent",
    "unreadable",
    "unrecognized_record",
    "confirmed_local_holder",
    "foreign_node_owner",
    "local_generation_unconfirmed",
    "pid_generation_mismatch",
    "local_owner_not_running",
    "identity_probe_inconclusive",
]

VERDICT_ABSENT: Final[Verdict] = "absent"
VERDICT_UNREADABLE: Final[Verdict] = "unreadable"
VERDICT_UNRECOGNIZED: Final[Verdict] = "unrecognized_record"
VERDICT_CONFIRMED_LOCAL: Final[Verdict] = "confirmed_local_holder"
VERDICT_FOREIGN: Final[Verdict] = "foreign_node_owner"
VERDICT_LOCAL_UNCONFIRMED: Final[Verdict] = "local_generation_unconfirmed"
VERDICT_MISMATCH: Final[Verdict] = "pid_generation_mismatch"
VERDICT_OWNER_GONE: Final[Verdict] = "local_owner_not_running"
VERDICT_PROBE_INCONCLUSIVE: Final[Verdict] = "identity_probe_inconclusive"

#: Verdicts that require a human or an operational follow-up before any lock state change.
REVIEW_REQUIRED_VERDICTS: Final[frozenset[Verdict]] = frozenset({
    VERDICT_UNREADABLE,
    VERDICT_UNRECOGNIZED,
    VERDICT_LOCAL_UNCONFIRMED,
    VERDICT_MISMATCH,
    VERDICT_OWNER_GONE,
    VERDICT_PROBE_INCONCLUSIVE,
})

RECORD_PROTOCOL_V2: Final[str] = "filelock/2"
RECORD_LEGACY: Final[str] = "legacy-pid-host"
RECORD_NONE: Final[str] = "none"

_MAX_PREVIEW: Final[int] = 256
_UINT64_MASK: Final[int] = (1 << 64) - 1
_READ_ONLY_FOOTER: Final[str] = "No marker was created, opened for writing, locked or removed by this inspection."


class ProcessProbe(NamedTuple):
    """
    System identity evidence for one PID.

    ``alive`` is ``None`` when the liveness probe itself failed (for example an unexpected ``OSError``); that is
    distinct from ``False`` (the PID is known not to exist). ``start`` is the process generation token, or ``None``
    when no start-time source is available or the process is gone.
    """

    alive: bool | None
    alive_error: str | None
    start: int | None
    start_error: str | None


#: A probe maps a PID to the identity evidence the operating system can provide.
Probe = Callable[[int], ProcessProbe]


def system_probe(pid: int) -> ProcessProbe:
    """Read liveness and the process generation token through ``filelock``'s identity layer."""
    alive: bool | None
    alive_error: str | None = None
    try:
        alive = process_alive(pid)
    except OSError as error:
        # The identity layer translates ESRCH/EPERM; anything else leaves the probe unknown rather than guessed.
        alive = None
        alive_error = f"{type(error).__name__}: {error}"
    start: int | None = None
    start_error: str | None = None
    if alive is not False:
        try:
            start = process_start_token(pid)
        except OSError as error:  # pragma: no cover  # platform token readers already swallow their own OSError
            start_error = f"{type(error).__name__}: {error}"
    return ProcessProbe(alive=alive, alive_error=alive_error, start=start, start_error=start_error)


def generations_match(recorded: int, current: int) -> bool:
    """
    Whether two start tokens name the same process generation.

    Mirrors the comparison in ``filelock._identity._process``: a boot ID hidden by the platform leaves only the
    low 64 start-time bits comparable, and a zero high half on either token makes the low bits the whole evidence.
    """
    return current == recorded or (
        0 in {current >> 64, recorded >> 64} and current & _UINT64_MASK == recorded & _UINT64_MASK
    )


@dataclass(frozen=True)
class OwnershipFinding:
    """The read-only verdict for one lock marker path."""

    path: str
    verdict: Verdict
    review_required: bool
    exists: bool
    read_state: str
    read_error: str | None
    record_kind: str
    local_host: str
    recorded_host: str | None
    host_match: bool | None
    pid: int | None
    mode: str | None
    recorded_start: int | None
    probe_alive: bool | None
    probe_alive_error: str | None
    current_start: int | None
    start_error: str | None
    generation_match: bool | None
    reasons: tuple[str, ...]
    stat_info: dict[str, int] | None
    marker_text: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the finding."""
        return {
            "path": self.path,
            "verdict": self.verdict,
            "review_required": self.review_required,
            "exists": self.exists,
            "read_state": self.read_state,
            "read_error": self.read_error,
            "record_kind": self.record_kind,
            "local_host": self.local_host,
            "recorded_host": self.recorded_host,
            "host_match": self.host_match,
            "pid": self.pid,
            "mode": self.mode,
            "recorded_start": self.recorded_start,
            "probe_alive": self.probe_alive,
            "probe_alive_error": self.probe_alive_error,
            "current_start": self.current_start,
            "start_error": self.start_error,
            "generation_match": self.generation_match,
            "reasons": list(self.reasons),
            "stat": self.stat_info,
            "marker_text": self.marker_text,
        }


@dataclass(frozen=True)
class BaselineReport:
    """A host baseline report over the inspected paths."""

    generated_at: str
    node: str
    python_version: str
    platform: str
    findings: tuple[OwnershipFinding, ...]

    def summary(self) -> dict[str, int]:
        """Count findings per verdict."""
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.verdict] = counts.get(finding.verdict, 0) + 1
        return dict(sorted(counts.items()))

    @property
    def review_required_count(self) -> int:
        """Number of findings that need a follow-up review."""
        return sum(finding.review_required for finding in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable report."""
        return {
            "report": "filelock-lock-ownership-baseline",
            "generated_at": self.generated_at,
            "node": self.node,
            "python_version": self.python_version,
            "platform": self.platform,
            "summary": self.summary(),
            "review_required_count": self.review_required_count,
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def to_json(self, *, indent: int = 2) -> str:
        """Serialize the report as JSON."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)


def inspect_path(path: str | os.PathLike[str], *, probe: Probe | None = None) -> OwnershipFinding:
    """
    Inspect one lock marker without acquiring or modifying it.

    :param path: the marker file path (a directory or other non-regular node is reported unreadable)
    :param probe: optional process-identity probe for controlled diagnostics and tests; defaults to the system
        identity layer
    :returns: a :class:`OwnershipFinding` with the verdict and the evidence behind it
    """
    target = os.fspath(path)
    local_host = host_name()
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return _finding(
            target,
            VERDICT_ABSENT,
            read_state="missing",
            local_host=local_host,
            exists=False,
            reasons=(f"no marker at {target!r}; nothing records a lock for this path",),
        )
    except OSError as error:
        return _finding(
            target,
            VERDICT_UNREADABLE,
            read_state="unreadable",
            local_host=local_host,
            read_error=f"{type(error).__name__}: {error}",
            reasons=(f"lstat failed for {target!r}: {error}",),
        )

    if not stat.S_ISREG(st.st_mode):
        kind = _node_kind(st.st_mode)
        return _finding(
            target,
            VERDICT_UNREADABLE,
            read_state="not_regular",
            local_host=local_host,
            read_error=f"not a regular marker file: {kind} ({stat.filemode(st.st_mode)})",
            stat_info=_stat_dict(st),
            reasons=(f"{target!r} is a {kind}; reads never follow symlinks or block on non-regular nodes",),
        )
    return _inspect_regular(target, st, local_host, probe)


def _inspect_regular(target: str, st: os.stat_result, local_host: str, probe: Probe | None) -> OwnershipFinding:
    stat_info = _stat_dict(st)
    try:
        content, _opened_stat = read_lock_file(target)
    except OSError as error:
        return _finding(
            target,
            VERDICT_UNREADABLE,
            read_state="unreadable",
            local_host=local_host,
            read_error=f"{type(error).__name__}: {error}",
            stat_info=stat_info,
            reasons=(f"opening/reading the marker failed: {error}",),
        )

    if content is None:
        return _finding(
            target,
            VERDICT_UNREADABLE,
            read_state="unreadable",
            local_host=local_host,
            read_error="marker is larger than 1024 bytes or is not valid UTF-8",
            stat_info=stat_info,
            reasons=("marker content cannot be decoded as a lock record (oversized, binary or a partial write)",),
        )

    parsed = _parse_owner_record(content)
    if parsed is None:
        preview = content[:_MAX_PREVIEW].replace("\n", "\\n")
        return _finding(
            target,
            VERDICT_UNRECOGNIZED,
            read_state="readable",
            local_host=local_host,
            record_kind=RECORD_NONE,
            stat_info=stat_info,
            marker_text=content,
            reasons=(
                (
                    "content is not a filelock/2 owner record or a legacy pid/host marker; ownership cannot be "
                    "established from a truncated write or an unknown producer"
                ),
                f"content preview: {preview!r}",
            ),
        )

    identity = (probe or system_probe)(parsed.pid)
    host_match = _host_matches(parsed.host, local_host)
    verdict, reasons, generation_match = _classify_owner(
        pid=parsed.pid,
        recorded_host=parsed.host,
        recorded_start=parsed.start,
        mode=parsed.mode,
        record_kind=parsed.kind,
        local_host=local_host,
        host_match=host_match,
        identity=identity,
    )
    return OwnershipFinding(
        path=target,
        verdict=verdict,
        review_required=verdict in REVIEW_REQUIRED_VERDICTS,
        exists=True,
        read_state="readable",
        read_error=None,
        record_kind=parsed.kind,
        local_host=local_host,
        recorded_host=parsed.host,
        host_match=host_match,
        pid=parsed.pid,
        mode=parsed.mode,
        recorded_start=parsed.start,
        probe_alive=identity.alive,
        probe_alive_error=identity.alive_error,
        current_start=identity.start,
        start_error=identity.start_error,
        generation_match=generation_match,
        reasons=tuple(reasons),
        stat_info=stat_info,
        marker_text=content,
    )


class _ParsedMarker(NamedTuple):
    """The owner identity extracted from a readable marker."""

    kind: str
    pid: int
    host: str
    start: int | None
    mode: str | None


def _parse_owner_record(content: str) -> _ParsedMarker | None:
    r"""Parse a protocol-2 marker, falling back to the legacy ``pid\nhost[\nstart]`` form."""
    record = parse_marker(content)
    if record is not None:
        return _ParsedMarker(RECORD_PROTOCOL_V2, record.pid, record.hostname, record.start, record.mode)
    holder = parse_lock_holder(content)
    if holder is None:
        return None
    pid, hostname, start = holder
    return _ParsedMarker(RECORD_LEGACY, pid, hostname, start, None)


def build_report(paths: Sequence[str | os.PathLike[str]], *, probe: Probe | None = None) -> BaselineReport:
    """Inspect many paths and assemble one host baseline report."""
    findings = tuple(inspect_path(path, probe=probe) for path in paths)
    return BaselineReport(
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        node=host_name(),
        python_version=platform.python_version(),
        platform=sys.platform,
        findings=findings,
    )


def render_text(report: BaselineReport) -> str:
    """Render the report as a stable, scan-friendly text baseline."""
    reviewed = sum(finding.review_required for finding in report.findings)
    lines = [
        "filelock lock-ownership baseline (read-only inspection)",
        f"node: {report.node}    python: {report.python_version} ({report.platform})    at: {report.generated_at}",
        f"paths: {len(report.findings)}    review required: {reviewed}",
        f"summary: {', '.join(f'{key}={value}' for key, value in report.summary().items()) or 'no findings'}",
    ]
    for finding in report.findings:
        lines.extend(_render_finding(finding))
    lines.extend(("", _READ_ONLY_FOOTER))
    return "\n".join(lines) + "\n"


def _render_finding(finding: OwnershipFinding) -> list[str]:
    flag = "REVIEW" if finding.review_required else "OK    "
    lines = [
        "",
        f"[{flag}] {finding.verdict}  {finding.path}",
        f"  read={finding.read_state}" + (f" error={finding.read_error}" if finding.read_error else ""),
    ]
    if finding.record_kind != RECORD_NONE:
        lines.extend([
            (
                f"  record={finding.record_kind} pid={finding.pid} host={finding.recorded_host!r} "
                f"mode={finding.mode} start={finding.recorded_start}"
            ),
            (
                f"  local_node={finding.local_host!r} host_match={finding.host_match} "
                f"probe_alive={finding.probe_alive} current_start={finding.current_start} "
                f"generation_match={finding.generation_match}"
            ),
        ])
    lines.extend(f"  - {reason}" for reason in finding.reasons)
    return lines


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point: ``python -m filelock.diagnose PATH ... [--json]``."""
    parser = argparse.ArgumentParser(
        prog="python -m filelock.diagnose",
        description=(
            "Read-only check of lock-marker ownership and readability for host baseline reports. "
            "Never acquires a lock or creates/changes marker files."
        ),
    )
    parser.add_argument("paths", nargs="+", help="lock marker files, or shared directories to scan")
    parser.add_argument("--recursive", "-r", action="store_true", help="scan directories recursively")
    parser.add_argument("--json", action="store_true", help="emit the full report as JSON")
    args = parser.parse_args(argv)

    expanded: list[str] = []
    for raw_path in args.paths:
        expanded.extend(_expand_path(str(raw_path), recursive=args.recursive))
    report = build_report(expanded)
    if args.json:
        sys.stdout.write(report.to_json() + "\n")
    else:
        sys.stdout.write(render_text(report))
    return 0


def _expand_path(raw_path: str, *, recursive: bool) -> list[str]:
    root = pathlib.Path(raw_path)
    if not root.is_dir():
        return [raw_path]
    if recursive:
        return [str(path) for path in sorted(root.rglob("*")) if path.is_file() or path.is_symlink()]
    with os.scandir(raw_path) as entries:
        return [
            entry.path
            for entry in sorted(entries, key=lambda item: item.name)
            if entry.is_file(follow_symlinks=False) or entry.is_symlink()
        ]


def _host_matches(recorded_host: str, local_host: str) -> bool:
    # Compare both the escaped wire form and a normalized spelling so raw and escaped hostnames still agree.
    return recorded_host == local_host or describe_host_name(recorded_host) == describe_host_name(local_host)


def _classify_owner(  # ruff:ignore[too-many-arguments]  # every keyword is one piece of identity evidence
    *,
    pid: int,
    recorded_host: str,
    recorded_start: int | None,
    mode: str | None,
    record_kind: str,
    local_host: str,
    host_match: bool,
    identity: ProcessProbe,
) -> tuple[Verdict, list[str], bool | None]:
    reasons: list[str] = []
    if mode == "unknown":
        reasons.append(
            "marker declares an unknown lock mode; the record is preserved as an opaque newer-protocol owner"
        )
    if not host_match:
        reasons.extend(_foreign_reasons(pid, recorded_host, local_host, identity))
        return VERDICT_FOREIGN, reasons, None
    reasons.append(f"recorded host {recorded_host!r} matches this node identity {local_host!r}")
    verdict, local_reasons, generation_match = _classify_local_owner(
        pid=pid,
        recorded_start=recorded_start,
        record_kind=record_kind,
        identity=identity,
    )
    reasons.extend(local_reasons)
    return verdict, reasons, generation_match


def _foreign_reasons(pid: int, recorded_host: str, local_host: str, identity: ProcessProbe) -> list[str]:
    probe_detail = (
        f"alive={identity.alive}"
        + (f" ({identity.alive_error})" if identity.alive_error else "")
        + f", current_start={identity.start}"
        + (f" ({identity.start_error})" if identity.start_error else "")
    )
    return [
        (
            f"recorded host {recorded_host!r} does not match this node identity {local_host!r}; "
            "the lock is attributed to another host or PID namespace and this node cannot confirm its hold"
        ),
        (
            f"local probe of PID {pid} on this node: {probe_detail}; "
            "the shared PID number is not evidence of the same owner across hosts"
        ),
    ]


def _classify_local_owner(
    *, pid: int, recorded_start: int | None, record_kind: str, identity: ProcessProbe
) -> tuple[Verdict, list[str], bool | None]:
    if identity.alive is None:
        return (
            VERDICT_PROBE_INCONCLUSIVE,
            [
                (
                    f"the liveness probe for PID {pid} was inconclusive: {identity.alive_error}; "
                    "without usable process identity the ownership stays unconfirmed pending review"
                ),
            ],
            None,
        )
    if identity.alive is False:
        reasons = [
            (
                f"PID {pid} is not alive on this node; the recorded owner process has exited, so the marker is a "
                "stale candidate, but this read-only entry leaves it untouched for review or the regular recovery path"
            ),
        ]
        if recorded_start is not None:
            reasons.append("the record carries a generation token, but a dead PID exposes no current token to compare")
        return VERDICT_OWNER_GONE, reasons, None

    current_start = identity.start
    if recorded_start is None:
        return (
            VERDICT_LOCAL_UNCONFIRMED,
            [
                (
                    f"PID {pid} is alive (current start token {current_start}), but the {record_kind} record carries "
                    "no process start token; there is no generation evidence, so a PID reused by a later startup "
                    "cannot be ruled out"
                ),
            ],
            None,
        )
    if current_start is None:
        detail = f": {identity.start_error}" if identity.start_error else ""
        return (
            VERDICT_PROBE_INCONCLUSIVE,
            [
                (
                    f"PID {pid} is alive but the system cannot read its process start time{detail}; "
                    f"recorded generation {recorded_start} cannot be compared"
                ),
            ],
            None,
        )
    if generations_match(recorded_start, current_start):
        return (
            VERDICT_CONFIRMED_LOCAL,
            [
                (
                    f"PID {pid} is alive and its process generation token matches the recorded start {recorded_start}; "
                    "host, liveness and generation evidence agree on a holder belonging to this node"
                ),
            ],
            True,
        )
    return (
        VERDICT_MISMATCH,
        [
            (
                f"the host matches but the process generation differs: recorded start {recorded_start} "
                f"versus current {current_start}; PID {pid} has likely been reallocated after a restart, "
                "so the marker does not identify the current occupant"
            ),
        ],
        False,
    )


def _finding(  # ruff:ignore[too-many-arguments]  # one keyword per evidence slot of the finding
    path: str,
    verdict: Verdict,
    *,
    read_state: str,
    local_host: str,
    exists: bool = True,
    read_error: str | None = None,
    record_kind: str = RECORD_NONE,
    recorded_host: str | None = None,
    host_match: bool | None = None,
    pid: int | None = None,
    mode: str | None = None,
    recorded_start: int | None = None,
    probe_alive: bool | None = None,
    probe_alive_error: str | None = None,
    current_start: int | None = None,
    start_error: str | None = None,
    generation_match: bool | None = None,
    reasons: tuple[str, ...] = (),
    stat_info: dict[str, int] | None = None,
    marker_text: str | None = None,
) -> OwnershipFinding:
    return OwnershipFinding(
        path=path,
        verdict=verdict,
        review_required=verdict in REVIEW_REQUIRED_VERDICTS,
        exists=exists,
        read_state=read_state,
        read_error=read_error,
        record_kind=record_kind,
        local_host=local_host,
        recorded_host=recorded_host,
        host_match=host_match,
        pid=pid,
        mode=mode,
        recorded_start=recorded_start,
        probe_alive=probe_alive,
        probe_alive_error=probe_alive_error,
        current_start=current_start,
        start_error=start_error,
        generation_match=generation_match,
        reasons=reasons,
        stat_info=stat_info,
        marker_text=marker_text,
    )


def _stat_dict(st: os.stat_result) -> dict[str, int]:
    return {
        "dev": st.st_dev,
        "ino": st.st_ino,
        "mode": st.st_mode,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
    }


def _node_kind(mode: int) -> str:
    return _NODE_KINDS.get(stat.S_IFMT(mode), "non-regular node")


_NODE_KINDS: Final[dict[int, str]] = {
    stat.S_IFLNK: "symlink",
    stat.S_IFDIR: "directory",
    stat.S_IFIFO: "fifo",
    stat.S_IFSOCK: "socket",
    stat.S_IFBLK: "block device",
    stat.S_IFCHR: "character device",
}


if __name__ == "__main__":
    raise SystemExit(main())
