#!/usr/bin/env python3
"""Read-only reconstruction of a Certbot certificate lineage's on-disk state.

The scanner deliberately does not import certbot._internal.storage.RenewableCert:
constructing that object calls _fix_symlinks(), and the renew path calls
ensure_deployed()/update_all_links_to(), all of which can change the evidence.
This tool only reads renewal configs, directory entries, symlink targets, file
metadata and receipt/log text.

It answers a narrow question: which on-disk step is corroborated by files, and
which step still needs to be confirmed against the running service?
"""
from __future__ import annotations

import argparse
import configparser
import datetime
import hashlib
import json
import os
import re
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

try:
    from cryptography import x509
except ImportError:  # pragma: no cover - cryptography is a Certbot dependency
    x509 = None  # type: ignore[assignment]

KINDS = ("cert", "privkey", "chain", "fullchain")
LOG_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})(?:,\d{3})?:"
    r"(?P<level>[A-Z]+):(?P<logger>[^:]+):(?P<msg>.*)$"
)
ISO_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<msg>.*)$"
)
DEPLOY_START = re.compile(r"Running deploy-hook command: (?P<command>.+)$")
HOOK_RESULT = re.compile(
    r"^Hook '(?P<hook>[^']+)' (?:reported error code (?P<code>-?\d+)|ran with)"
)
RECEIPT_EXIT = re.compile(r"(?:exit|status|rc)\s*[=:]\s*(?P<code>-?\d+)", re.IGNORECASE)


class ScanError(Exception):
    """A directory or configuration cannot be inspected without guessing."""


@dataclass(frozen=True)
class FileEvidence:
    path: str
    exists: bool
    is_symlink: bool = False
    link_target: str = ""
    link_target_exists: bool = False
    size: Optional[int] = None
    sha256: Optional[str] = None
    mtime: Optional[str] = None
    serial: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    error: Optional[str] = None


@dataclass
class LinkState:
    kind: str
    live_path: str
    exists: bool
    is_symlink: bool
    target: str = ""
    target_exists: bool = False
    archive_version: Optional[int] = None
    archive_file: Optional[str] = None
    mtime: Optional[str] = None
    error: Optional[str] = None


@dataclass
class Candidate:
    version: int
    complete: bool
    missing: list[str] = field(default_factory=list)
    files: dict[str, FileEvidence] = field(default_factory=dict)


@dataclass
class Receipt:
    source: str
    line: int
    timestamp: Optional[str]
    hook: str
    command: str
    exit_code: Optional[int]
    lineage_match: bool
    detail: str


@dataclass
class TimelineEvent:
    order: int
    at: Optional[str]
    phase: int
    kind: str
    summary: str
    evidence: list[str] = field(default_factory=list)
    certainty: str = "observed-file"


@dataclass
class LineageReport:
    name: str
    config_path: str
    archive_dir: str
    live_dir: str
    declared: dict[str, str] = field(default_factory=dict)
    links: list[LinkState] = field(default_factory=list)
    candidates: list[Candidate] = field(default_factory=list)
    receipts: list[Receipt] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    pending_deploy: bool = False
    interrupted_write: bool = False
    deploy_hook: Optional[str] = None
    latest_complete: Optional[int] = None
    latest_archive: Optional[int] = None
    current_versions: dict[str, Optional[int]] = field(default_factory=dict)
    evidence_status: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "config_path": self.config_path,
            "archive_dir": self.archive_dir,
            "live_dir": self.live_dir,
            "declared": self.declared,
            "links": [vars(item) for item in self.links],
            "candidates": [
                {
                    "version": item.version,
                    "complete": item.complete,
                    "missing": item.missing,
                    "files": {kind: vars(ev) for kind, ev in item.files.items()},
                }
                for item in self.candidates
            ],
            "receipts": [vars(item) for item in self.receipts],
            "timeline": [vars(item) for item in self.timeline],
            "findings": self.findings,
            "pending_deploy": self.pending_deploy,
            "interrupted_write": self.interrupted_write,
            "deploy_hook": self.deploy_hook,
            "latest_complete": self.latest_complete,
            "latest_archive": self.latest_archive,
            "current_versions": self.current_versions,
            "evidence_status": self.evidence_status,
        }


def _iso_from_ns(ns: int) -> str:
    return (
        datetime.datetime.fromtimestamp(ns / 1_000_000_000, tz=datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _read_pem_cert(path: Path) -> tuple[Optional[str], Optional[str], Optional[str]]:
    if x509 is None:
        return None, None, None
    try:
        cert = x509.load_pem_x509_certificate(path.read_bytes())
    except (OSError, ValueError):
        return None, None, None
    return (
        str(cert.serial_number),
        cert.not_valid_before_utc.isoformat().replace("+00:00", "Z"),
        cert.not_valid_after_utc.isoformat().replace("+00:00", "Z"),
    )


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_link_target(link: Path, target: str) -> Path:
    candidate = Path(target)
    return candidate if candidate.is_absolute() else (link.parent / candidate)


def file_evidence(path: Path, kind: str) -> FileEvidence:
    """Inspect one file without following or modifying the entry itself."""
    try:
        info = os.lstat(path)
    except OSError as exc:
        return FileEvidence(str(path), exists=False, error=str(exc))

    is_link = stat.S_ISLNK(info.st_mode)
    target = ""
    target_exists = False
    if is_link:
        try:
            target = os.readlink(path)
        except OSError as exc:
            return FileEvidence(str(path), exists=True, is_symlink=True, error=str(exc))
        target_exists = _resolve_link_target(path, target).exists()

    evidence = FileEvidence(
        path=str(path),
        exists=True,
        is_symlink=is_link,
        link_target=target,
        link_target_exists=target_exists,
        mtime=_iso_from_ns(info.st_mtime_ns),
    )
    resolved = path.resolve()
    if resolved.is_file():
        try:
            details = {
                **vars(evidence),
                "size": resolved.stat().st_size,
                "sha256": _digest(resolved),
            }
            if kind == "cert":
                serial, not_before, not_after = _read_pem_cert(resolved)
                details.update(
                    serial=serial, not_before=not_before, not_after=not_after
                )
            evidence = FileEvidence(**details)
        except OSError as exc:
            evidence = FileEvidence(**{**vars(evidence), "error": str(exc)})
    return evidence


def parse_renewal_config(path: Path) -> configparser.ConfigParser:
    """Parse a Certbot renewal .conf whose first keys precede any section.

    configparser otherwise rejects the top-level keys that Certbot writes.
    Defaults let those keys be read as DEFAULT values without rewriting the
    evidence file.
    """
    parser = configparser.ConfigParser(interpolation=None, default_section="DEFAULT")
    parser.read_string(
        "[DEFAULT]\n" + path.read_text(encoding="utf-8"), source=str(path)
    )
    return parser


def _declared_path(value: str, config_path: Path) -> Path:
    candidate = Path(value)
    return candidate if candidate.is_absolute() else (config_path.parent / candidate).resolve()


def _link_version(kind: str, target: str) -> Optional[int]:
    match = re.fullmatch(rf"{kind}(\d+)\.pem", os.path.basename(target))
    return int(match.group(1)) if match else None


def scan_archive(archive_dir: Path) -> list[Candidate]:
    by_version: dict[int, Candidate] = {}
    if not archive_dir.is_dir():
        return []
    for entry in sorted(archive_dir.iterdir()):
        match = re.fullmatch(r"(cert|privkey|chain|fullchain)(\d+)\.pem", entry.name)
        if not match:
            continue
        kind, version_text = match.groups()
        candidate = by_version.setdefault(
            int(version_text), Candidate(version=int(version_text), complete=False)
        )
        candidate.files[kind] = file_evidence(entry, kind)
    for candidate in by_version.values():
        candidate.missing = [kind for kind in KINDS if kind not in candidate.files]
        candidate.complete = not candidate.missing and all(
            evidence.exists and (evidence.link_target_exists if evidence.is_symlink else True)
            for evidence in candidate.files.values()
        )
    return [by_version[key] for key in sorted(by_version)]


def _receipt_lineage_match(window: str, cert_name: str, live_dir: Path) -> bool:
    return cert_name in window or str(live_dir) in window


def _find_receipts(
    live_dir: Path,
    cert_name: str,
    log_files: Iterable[Path],
    receipt_files: Iterable[Path],
) -> list[Receipt]:
    receipts: list[Receipt] = []

    for path in receipt_files:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for number, raw in enumerate(lines, 1):
            stripped = raw.strip()
            if not stripped:
                continue
            parsed_time = ISO_LINE.match(stripped)
            timestamp = parsed_time.group("ts") if parsed_time else None
            text = parsed_time.group("msg") if parsed_time else stripped
            match = HOOK_RESULT.match(stripped)
            if match:
                code_text = match.group("code")
                receipts.append(
                    Receipt(
                        source=str(path),
                        line=number,
                        timestamp=timestamp,
                        hook=match.group("hook"),
                        command="",
                        exit_code=int(code_text) if code_text is not None else 0,
                        lineage_match=_receipt_lineage_match(raw, cert_name, live_dir),
                        detail=stripped,
                    )
                )
                continue
            exit_match = RECEIPT_EXIT.search(text)
            if exit_match and re.search(r"deploy|reload|renew", text, re.IGNORECASE):
                receipts.append(
                    Receipt(
                        source=str(path),
                        line=number,
                        timestamp=timestamp,
                        hook="receipt",
                        command=text,
                        exit_code=int(exit_match.group("code")),
                        lineage_match=_receipt_lineage_match(raw, cert_name, live_dir),
                        detail=stripped,
                    )
                )

    for path in log_files:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for index, raw in enumerate(lines):
            parsed = LOG_LINE.match(raw)
            if not parsed:
                continue
            message = parsed.group("msg")
            deploy = DEPLOY_START.search(message)
            if deploy:
                window = "\n".join(lines[max(0, index - 30): index + 6])
                receipts.append(
                    Receipt(
                        source=str(path),
                        line=index + 1,
                        timestamp=parsed.group("ts"),
                        hook="deploy-hook",
                        command=deploy.group("command"),
                        exit_code=None,
                        lineage_match=_receipt_lineage_match(window, cert_name, live_dir),
                        detail=message,
                    )
                )
                continue
            result = HOOK_RESULT.match(message)
            if result:
                code_text = result.group("code")
                # Attach a result line to the most recent un-resolved deploy event.
                for receipt in reversed(receipts):
                    if (
                        receipt.source == str(path)
                        and receipt.hook in ("deploy-hook", result.group("hook"))
                        and receipt.exit_code is None
                        and receipt.command
                    ):
                        receipt.exit_code = int(code_text) if code_text is not None else 0
                        receipt.detail += "\n" + message
                        break

    unique: dict[tuple[str, int, str], Receipt] = {}
    for receipt in receipts:
        unique[(receipt.source, receipt.line, receipt.command or receipt.detail)] = receipt
    return sorted(unique.values(), key=lambda item: (item.timestamp or "", item.source, item.line))


def _parse_event_time(value: Optional[str]) -> Optional[datetime.datetime]:
    if not value:
        return None
    text = value.replace("Z", "+00:00").replace(" ", "T", 1)
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed


def _candidate_event(candidate: Candidate, order: int) -> TimelineEvent:
    newest = max((ev.mtime for ev in candidate.files.values() if ev.mtime), default=None)
    cert = candidate.files.get("cert")
    if candidate.complete:
        summary = f"archive v{candidate.version} complete (4/4 members present)"
    else:
        summary = (
            f"archive v{candidate.version} incomplete; missing {', '.join(candidate.missing)}"
        )
    if cert and cert.serial:
        summary += f"; cert serial {cert.serial}; notAfter {cert.not_after}"
    return TimelineEvent(
        order=order,
        at=newest,
        phase=1,
        kind="archive-candidate",
        summary=summary,
        evidence=[f"{kind}: {ev.path}" for kind, ev in sorted(candidate.files.items())],
    )


def _link_event(link: LinkState, order: int) -> TimelineEvent:
    if not link.exists:
        summary = f"live/{link.kind}.pem missing"
    elif not link.is_symlink:
        summary = f"live/{link.kind}.pem is a regular file, not a Certbot symlink"
    elif link.archive_version is None:
        summary = f"live/{link.kind}.pem -> {link.target} (non-archive target)"
    else:
        summary = f"live/{link.kind}.pem -> archive v{link.archive_version}"
        if not link.target_exists:
            summary += " (dangling target)"
    return TimelineEvent(
        order=order,
        at=link.mtime,
        phase=2,
        kind="live-link",
        summary=summary,
        evidence=[f"{link.live_path} -> {link.target}" if link.target else link.live_path],
    )


def _receipt_event(receipt: Receipt, order: int) -> TimelineEvent:
    code = "exit unknown" if receipt.exit_code is None else f"exit {receipt.exit_code}"
    scope = "" if receipt.lineage_match else " [lineage not named in context]"
    return TimelineEvent(
        order=order,
        at=receipt.timestamp,
        phase=3,
        kind="deploy-receipt",
        summary=f"deploy-hook receipt ({code}){scope}: {receipt.command or receipt.hook}",
        evidence=[f"{receipt.source}:{receipt.line}"],
        certainty="observed-log",
    )


def _sort_timeline(events: list[TimelineEvent]) -> list[TimelineEvent]:
    def key(event: TimelineEvent) -> tuple[int, datetime.datetime, int]:
        parsed = _parse_event_time(event.at)
        if parsed is None:
            return (1, datetime.datetime.max.replace(tzinfo=datetime.timezone.utc), event.order)
        return (0, parsed, event.phase * 1000 + event.order)

    ordered = sorted(events, key=key)
    for number, event in enumerate(ordered, 1):
        event.order = number
    return ordered


def build_report(
    config_path: Path,
    log_files: Optional[list[Path]] = None,
    receipt_files: Optional[list[Path]] = None,
) -> LineageReport:
    """Build a report for one renewal config. No file or link is modified."""
    config_path = config_path.resolve()
    parser = parse_renewal_config(config_path)
    name = config_path.name[:-5]
    declared = {kind: parser.get("DEFAULT", kind, fallback="") for kind in KINDS}
    missing_keys = [kind for kind, value in declared.items() if not value]
    if missing_keys:
        raise ScanError(f"{config_path} is missing required keys: {', '.join(missing_keys)}")

    live_paths = {kind: _declared_path(declared[kind], config_path) for kind in KINDS}
    live_dir = live_paths["cert"].parent
    archive_text = parser.get("DEFAULT", "archive_dir", fallback="")
    if archive_text:
        archive_dir = _declared_path(archive_text, config_path)
    else:
        archive_dir = live_dir.parent.parent / "archive" / name

    report = LineageReport(
        name=name,
        config_path=str(config_path),
        archive_dir=str(archive_dir),
        live_dir=str(live_dir),
        declared=declared,
    )
    report.deploy_hook = parser.get("renewalparams", "renew_hook", fallback=None)

    for kind in KINDS:
        live = live_paths[kind]
        try:
            info = os.lstat(live)
        except OSError:
            report.links.append(LinkState(kind, str(live), False, False, error="missing"))
            continue
        if not stat.S_ISLNK(info.st_mode):
            report.links.append(
                LinkState(
                    kind, str(live), True, False, mtime=_iso_from_ns(info.st_mtime_ns),
                    error="not a symlink",
                )
            )
            continue
        target = os.readlink(live)
        target_path = _resolve_link_target(live, target)
        report.links.append(
            LinkState(
                kind=kind,
                live_path=str(live),
                exists=True,
                is_symlink=True,
                target=target,
                target_exists=target_path.exists(),
                archive_version=_link_version(kind, target),
                archive_file=str(target_path) if target_path.exists() else None,
                mtime=_iso_from_ns(info.st_mtime_ns),
            )
        )

    report.current_versions = {link.kind: link.archive_version for link in report.links}
    report.candidates = scan_archive(archive_dir)
    report.latest_archive = max((c.version for c in report.candidates), default=None)
    complete = [c.version for c in report.candidates if c.complete]
    report.latest_complete = max(complete) if complete else None

    current_numbers = [value for value in report.current_versions.values() if value is not None]
    if report.latest_complete is not None and current_numbers:
        report.pending_deploy = min(current_numbers) < report.latest_complete
    report.interrupted_write = bool(
        report.latest_archive is not None
        and report.latest_complete is not None
        and report.latest_archive > report.latest_complete
    )

    report.receipts = _find_receipts(
        live_dir, name, log_files or [], receipt_files or []
    )

    events: list[TimelineEvent] = []
    for candidate in report.candidates:
        events.append(_candidate_event(candidate, len(events) + 1))
    for link in report.links:
        events.append(_link_event(link, len(events) + 1))
    for receipt in report.receipts:
        events.append(_receipt_event(receipt, len(events) + 1))
    report.timeline = _sort_timeline(events)
    report.evidence_status = _evidence_status(report)
    report.findings = _findings(report)
    return report


def _evidence_status(report: LineageReport) -> list[dict[str, str]]:
    """Give each step an explicit status, separating files from service checks."""
    status: list[dict[str, str]] = []
    latest = next((c for c in report.candidates if c.version == report.latest_archive), None)
    if latest is None:
        archive_state = "absent"
        archive_basis = "no archive/*.pem entries were readable"
    elif latest.complete:
        archive_state = f"archive v{latest.version} complete"
        archive_basis = "directory listing; all four members present; cert PEM parsed"
    else:
        archive_state = f"archive v{latest.version} partial (missing {', '.join(latest.missing)})"
        archive_basis = "directory listing; at least one member missing"
    status.append(
        {
            "step": "archive candidate",
            "status": archive_state,
            "basis": archive_basis,
        }
    )

    current = sorted({v for v in report.current_versions.values() if v is not None})
    if any(not link.is_symlink for link in report.links):
        live_state = "not a valid Certbot live tree"
    elif len(current) > 1:
        live_state = f"mixed across versions {current}"
    elif not current:
        live_state = "live links missing or non-archive"
    else:
        live_state = f"live points at v{current[0]}"
    status.append(
        {
            "step": "live pointer",
            "status": live_state,
            "basis": "lstat/readlink only; links were not followed for repair",
        }
    )

    bound = [receipt for receipt in report.receipts if receipt.lineage_match]
    if bound:
        codes = {str(r.exit_code) if r.exit_code is not None else "unknown" for r in bound}
        deploy_state = f"{len(bound)} bound receipt(s), exit {', '.join(sorted(codes))}"
        deploy_basis = "receipt/log text naming this certificate or live directory"
    elif report.receipts:
        deploy_state = "receipt exists but is not tied to this lineage"
        deploy_basis = "receipt/log text lacks a nearby certificate name or live path"
    else:
        deploy_state = "absent"
        deploy_basis = "no deploy-hook line or receipt file matched"
    status.append({"step": "deploy receipt", "status": deploy_state, "basis": deploy_basis})
    status.append(
        {
            "step": "service loaded certificate",
            "status": "not established by files",
            "basis": "requires asking the service which cert/worker state is active",
        }
    )
    return status


def _findings(report: LineageReport) -> list[str]:
    findings: list[str] = []
    found = [c.version for c in report.candidates if c.complete]
    partial = [c.version for c in report.candidates if not c.complete]
    current = sorted({v for v in report.current_versions.values() if v is not None})

    if not report.candidates:
        findings.append(
            "No archive/*.pem candidates were found; the archive path or storage is unavailable."
        )
    else:
        findings.append(
            f"Archive contains complete candidate(s) {found or 'none'}"
            + (f" and partial candidate(s) {partial}" if partial else "")
            + "."
        )
    if any(not link.is_symlink for link in report.links):
        findings.append(
            "One or more live entries is not a symlink; Certbot would reject this lineage."
        )
    if any(link.is_symlink and not link.target_exists for link in report.links):
        findings.append("A live symlink is dangling; the current certificate files are not usable.")
    if len(current) > 1:
        findings.append(
            f"live links disagree across versions {current}; the live switch stopped mid-way."
        )
    if report.interrupted_write:
        findings.append(
            f"Archive v{report.latest_archive} is a partial candidate newer than the newest "
            f"complete version (v{report.latest_complete}); file evidence indicates an "
            "interrupted archive write."
        )
    if report.pending_deploy:
        findings.append(
            f"archive v{report.latest_complete} is complete but live still points at "
            f"v{', '.join(str(value) for value in current)}; file evidence stops "
            "before the live switch."
        )
    bound_receipts = [receipt for receipt in report.receipts if receipt.lineage_match]
    if report.receipts and not bound_receipts:
        findings.append(
            "A deploy-hook line exists, but no nearby context names this lineage; "
            "treat it as unbound and do not use it for this certificate."
        )
    if report.pending_deploy and not bound_receipts:
        findings.append(
            "No deploy-hook receipt tied to this lineage was found for the pending version; "
            "the service-side reload cannot be inferred from these files."
        )
    if bound_receipts and report.pending_deploy:
        findings.append(
            "A bound deploy receipt exists alongside a pending version; it may belong to an "
            "earlier renewal. Confirm the hook timestamp and the service's loaded certificate."
        )
    if report.deploy_hook and not report.receipts:
        findings.append(
            f"renewalparams.renew_hook is configured ({report.deploy_hook}) but no "
            "receipt was found."
        )
    if not report.deploy_hook and not report.receipts:
        findings.append(
            "No renew_hook is configured and no receipt was found; deployment may be manual. "
            "Check the service configuration directly."
        )
    return findings


def _conclusion(report: LineageReport) -> str:
    complete = [c.version for c in report.candidates if c.complete]
    current = sorted({v for v in report.current_versions.values() if v is not None})
    bound_receipts = [receipt for receipt in report.receipts if receipt.lineage_match]

    if not complete:
        if report.interrupted_write:
            return (
                f"File evidence stops at archive v{report.latest_archive}, which is partial. "
                "No complete candidate is established by files; verify the storage mount/write "
                "and then confirm with the service which certificate it currently serves."
            )
        return (
            "Archive completeness is not established. File evidence is insufficient to "
            "name a candidate; verify the storage mount and archive path before drawing "
            "any service conclusion."
        )
    newest = max(complete)
    if report.interrupted_write:
        newest_candidate = next(
            candidate for candidate in report.candidates
            if candidate.version == report.latest_archive
        )
        return (
            f"File evidence establishes archive v{newest} is complete and live points at "
            f"v{', '.join(str(value) for value in current)}. A newer archive "
            f"v{report.latest_archive} is partial (missing "
            f"{', '.join(newest_candidate.missing)}); the interrupted step is the archive write "
            "for that candidate, before any live switch or deploy receipt. Confirm with the "
            "service which certificate it currently serves and whether storage was interrupted."
        )
    if report.pending_deploy:
        return (
            f"File evidence establishes archive v{newest} is complete, while live points at "
            f"v{', '.join(str(value) for value in current)}. This is a pre-deploy/interrupted "
            "state: the live switch and deploy receipt are not corroborated by the files. "
            "Confirm with the service which certificate it loaded and whether a reload is "
            "still required."
        )
    if not bound_receipts:
        return (
            f"File evidence establishes live points at archive v{newest}. No deploy "
            "receipt tied to this lineage was found, so the hook/reload step is "
            "unconfirmed; the service may still be serving the previous certificate. "
            "Verify the loaded certificate and reload time with the service."
        )
    return (
        f"File evidence establishes live points at archive v{newest}, and a deploy receipt "
        "exists. That confirms a hook ran at some point, not that the currently running "
        "service loaded this certificate; verify the loaded cert and reload time with the "
        "service."
    )


def render_markdown(report: LineageReport, include_hashes: bool = False) -> str:
    """Render a human-readable report that keeps evidence and inference separate."""
    lines = [
        f"# Certbot forensic snapshot: {report.name}",
        "",
        "Read-only snapshot. No symlink, certificate, config or service state was changed.",
        "",
        "## Identity",
        "",
        f"- renewal config: `{report.config_path}`",
        f"- archive: `{report.archive_dir}`",
        f"- live: `{report.live_dir}`",
        f"- configured deploy hook: `{report.deploy_hook or '(none)'}`",
        "",
        "## Current live targets",
        "",
        "| kind | live path | target | archive v | target exists |",
        "| --- | --- | --- | --- | --- |",
    ]
    for link in report.links:
        lines.append(
            f"| {link.kind} | `{link.live_path}` | `{link.target or link.error or ''}` | "
            f"{link.archive_version if link.archive_version is not None else '-'} | "
            f"{'yes' if link.target_exists else 'no'} |"
        )
    lines += ["", "## Archive candidates", ""]
    if not report.candidates:
        lines.append("No candidates found.")
    for candidate in report.candidates:
        lines.append(
            f"- v{candidate.version}: "
            + ("complete" if candidate.complete else f"incomplete ({', '.join(candidate.missing)})")
        )
        for kind in KINDS:
            evidence = candidate.files.get(kind)
            if evidence is None:
                continue
            details = evidence.mtime or ""
            if evidence.serial:
                details += f", serial {evidence.serial}, notAfter {evidence.not_after}"
            if include_hashes and evidence.sha256:
                details += f", sha256 {evidence.sha256}"
            lines.append(f"  - {kind}: `{evidence.path}` ({details or 'no metadata'})")

    lines += ["", "## Timeline (archive -> live -> receipt)", ""]
    for event in report.timeline:
        stamp = event.at or "time unknown"
        lines.append(f"{event.order}. `{stamp}` [{event.certainty}] {event.summary}")
        for evidence in event.evidence:
            lines.append(f"   - evidence: `{evidence}`")

    lines += ["", "## Evidence status", "", "| step | status | basis |", "| --- | --- | --- |"]
    for row in report.evidence_status:
        lines.append(f"| {row['step']} | {row['status']} | {row['basis']} |")

    lines += ["", "## Findings", ""]
    lines.extend(f"- {finding}" for finding in report.findings)

    lines += [
        "",
        "## Bounded conclusion",
        "",
        _conclusion(report),
        "",
        "## Still requires service-side confirmation",
        "",
        "- Which certificate file the running process opened (ask the service, "
        "not the filesystem).",
        "- Whether the process/workers were reloaded after the deploy-hook ran.",
        "- A deploy receipt records hook execution; exit 0 does not prove the service "
        "loaded the new cert.",
    ]
    return "\n".join(lines) + "\n"


def discover_logs(config_path: Path, logs_dir: Optional[Path]) -> list[Path]:
    """Return Certbot log files, newest first, without reading anything else."""
    candidates: list[Path] = []
    directory = logs_dir
    if directory is None:
        sibling = config_path.resolve().parent.parent / "logs"
        directory = sibling if sibling.is_dir() else None
    if directory is not None and directory.is_dir():
        for entry in directory.iterdir():
            if entry.is_file() and entry.name.startswith("letsencrypt.log"):
                candidates.append(entry)
    return sorted(candidates, key=lambda item: item.stat().st_mtime, reverse=True)


class AliasMap:
    """Optional controlled codenames for sensitive absolute paths."""

    def __init__(self, pairs: Iterable[str]) -> None:
        mappings: list[tuple[str, str]] = []
        for pair in pairs:
            if "=" not in pair:
                raise ValueError("--alias must be LABEL=PATH")
            label, path = pair.split("=", 1)
            mappings.append((str(Path(path).expanduser().resolve()), label))
        self.mappings = sorted(mappings, key=lambda item: len(item[0]), reverse=True)

    def redact(self, text: str) -> str:
        for path, label in self.mappings:
            text = text.replace(path, f"<{label}>")
        return text


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only Certbot lineage forensic snapshot (never repairs or reloads)."
    )
    parser.add_argument("--config", required=True, type=Path, help="path to renewal/<name>.conf")
    parser.add_argument("--logs-dir", type=Path, default=None, help="Certbot logs directory")
    parser.add_argument(
        "--receipt",
        action="append",
        default=[],
        type=Path,
        help="explicit deploy receipt file (repeatable)",
    )
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--include-hashes", action="store_true")
    parser.add_argument(
        "--alias",
        action="append",
        default=[],
        metavar="LABEL=PATH",
        help="replace an absolute path with a controlled codename (repeatable)",
    )
    args = parser.parse_args(argv)

    try:
        aliases = AliasMap(args.alias)
        report = build_report(args.config, discover_logs(args.config, args.logs_dir), args.receipt)
        if args.format == "json":
            output = json.dumps(report.to_dict(), indent=2, sort_keys=True)
        else:
            output = render_markdown(report, include_hashes=args.include_hashes)
    except (OSError, ScanError, configparser.Error, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(aliases.redact(output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
