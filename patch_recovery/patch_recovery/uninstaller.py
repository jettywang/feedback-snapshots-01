"""Uninstall adapters: the recording uninstaller and the real subprocess one.

The recording uninstaller is the drill instrument required by the task:

* it records every issued command as the exact argv shape pipenv's clean
  routine uses (``[<python>, <pip-runner>, "uninstall", <name>, "-y"]``,
  see ``pipenv/routines/clean.py:69-75``);
* it persists a JSONL event journal (``issued`` / ``applied`` / ``receipt``);
* it performs the real filesystem removal inside a fixture site-packages tree
  (driven by RECORD), so post-scan observations are genuine;
* it can simulate a lost receipt either after the unlink
  (``receipt_lost_after_apply``) or before it
  (``receipt_lost_before_apply``).

``SubprocessUninstaller`` runs the same argv against a real interpreter for
the operator-facing CLI (dry-run by default).
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .inventory import TreeInventory
from .model import InstalledDist


def detect_pip_runner() -> str:
    """Resolve the pip runner the same way pipenv's clean path does.

    Returns the patched ``pip/__pip-runner__.py`` path when pipenv is
    importable, otherwise the ``"-m pip"`` sentinel handled by
    :func:`build_uninstall_argv`.
    """
    try:  # pragma: no cover - environment dependent
        from pipenv.patched.pip._internal.utils.misc import get_runnable_pip

        return get_runnable_pip()
    except Exception:
        return "-m pip"


def build_uninstall_argv(
    python_executable: str,
    name: str,
    pip_runner: str | None = None,
) -> list[str]:
    runner = pip_runner if pip_runner is not None else detect_pip_runner()
    if runner == "-m pip":
        return [python_executable, "-m", "pip", "uninstall", name, "-y"]
    return [python_executable, runner, "uninstall", name, "-y"]


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


@dataclass
class UninstallRequest:
    action_id: str
    env_id: str
    python_executable: str
    name: str
    target_fp: str
    identity: dict[str, Any]
    argv: list[str]
    sequence: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "sequence": self.sequence,
            "env_id": self.env_id,
            "python_executable": self.python_executable,
            "name": self.name,
            "target_fp": self.target_fp,
            "identity": self.identity,
            "argv": self.argv,
        }


@dataclass
class UninstallResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""
    argv: list[str] = field(default_factory=list)
    already_absent: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "argv": self.argv,
            "already_absent": self.already_absent,
        }


class ReceiptLostError(RuntimeError):
    """Raised when an uninstall effect happened (or was attempted) but no
    receipt reached the caller -- modelling the interrupted clean."""

    def __init__(self, request: UninstallRequest, phase: str):
        self.request = request
        self.phase = phase
        super().__init__(
            f"receipt lost for {request.action_id} ({request.name}) at {phase}"
        )


def _remove_distribution_files(site_packages: Path, dist: InstalledDist) -> list[str]:
    """Remove a fixture distribution using its RECORD plus dist-info dir."""
    removed: list[str] = []
    dist_info = Path(dist.dist_info)
    record_path = dist_info / "RECORD"
    record_paths: list[Path] = []
    if record_path.exists():
        for line in record_path.read_text(encoding="utf-8").splitlines():
            rel = line.split(",", 1)[0].strip()
            if rel:
                record_paths.append((site_packages / rel).resolve())

    site_resolved = site_packages.resolve()
    for path in record_paths:
        try:
            path.relative_to(site_resolved)
        except ValueError:
            continue
        if path.is_file() or path.is_symlink():
            path.unlink()
            removed.append(str(path))
        elif path.is_dir():
            shutil_rmtree(path)
            removed.append(str(path))

    if dist_info.exists():
        shutil_rmtree(dist_info)
        removed.append(str(dist_info))

    # Remove now-empty package directories left behind.
    package_dir = site_packages / dist.canonical.replace("-", "_")
    if package_dir.is_dir():
        try:
            next(package_dir.iterdir())
        except StopIteration:
            package_dir.rmdir()
            removed.append(str(package_dir))
    return removed


def shutil_rmtree(path: Path) -> None:
    import shutil

    shutil.rmtree(path, ignore_errors=True)


class RecordingUninstaller:
    """Deterministic, journaling uninstaller double for drill environments."""

    def __init__(
        self,
        bundle: Any,
        journal_path: str | Path | None = None,
        faults: dict[str, str] | None = None,
        label: str = "recording-uninstaller",
    ):
        self.bundle = bundle
        self.journal_path = Path(journal_path) if journal_path else None
        self.faults = dict(faults or {})
        self.label = label
        self.calls: list[UninstallRequest] = []
        self.results: list[UninstallResult] = []
        self._event_seq = 0
        if self.journal_path is not None:
            self.journal_path.parent.mkdir(parents=True, exist_ok=True)
            # Start a fresh journal for this recorder session.
            self.journal_path.write_text("", encoding="utf-8")

    def _emit(self, event: dict[str, Any]) -> None:
        if self.journal_path is None:
            return
        self._event_seq += 1
        event.setdefault("ts", _now_iso())
        event.setdefault("seq", self._event_seq)
        with self.journal_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def _fault_for(self, request: UninstallRequest) -> str | None:
        return self.faults.get(request.action_id) or self.faults.get(request.name)

    def uninstall(self, request: UninstallRequest) -> UninstallResult:
        self.calls.append(request)
        self._emit({"event": "issued", "intent_id": request.action_id,
                    "request": request.to_dict()})

        env = self.bundle.env(request.env_id)
        current = TreeInventory.scan(env)
        dist = current.find_fp(request.target_fp)

        fault = self._fault_for(request)
        if fault == "receipt_lost_before_apply":
            self._emit({"event": "receipt_lost", "intent_id": request.action_id,
                        "phase": "before_apply"})
            raise ReceiptLostError(request, "before_apply")

        if dist is None:
            result = UninstallResult(
                returncode=0,
                stdout=f"WARNING: Package(s) not found: {request.name}",
                argv=request.argv,
                already_absent=True,
            )
            self.results.append(result)
            self._emit({"event": "receipt", "intent_id": request.action_id,
                        "result": result.to_dict()})
            return result

        removed = _remove_distribution_files(env.site_packages, dist)
        self._emit({"event": "applied", "intent_id": request.action_id,
                    "removed_paths": removed})

        if fault == "receipt_lost_after_apply":
            self._emit({"event": "receipt_lost", "intent_id": request.action_id,
                        "phase": "after_apply"})
            raise ReceiptLostError(request, "after_apply")

        if fault == "returncode_1":
            result = UninstallResult(
                returncode=1, stderr="simulated uninstall failure", argv=request.argv
            )
            self.results.append(result)
            self._emit({"event": "receipt", "intent_id": request.action_id,
                        "result": result.to_dict()})
            return result

        result = UninstallResult(
            returncode=0,
            stdout=(
                f"Found existing installation: {dist.name} {dist.version}\n"
                f"Uninstalling {dist.name}-{dist.version}: "
                f"  Successfully uninstalled {dist.name}-{dist.version}"
            ),
            argv=request.argv,
        )
        self.results.append(result)
        self._emit({"event": "receipt", "intent_id": request.action_id,
                    "result": result.to_dict()})
        return result


class SubprocessUninstaller:
    """Run the real uninstall argv against a real interpreter."""

    def __init__(self, *, timeout: int = 300):
        self.timeout = timeout
        self.calls: list[UninstallRequest] = []
        self.results: list[UninstallResult] = []

    def uninstall(self, request: UninstallRequest) -> UninstallResult:
        self.calls.append(request)
        completed = subprocess.run(
            request.argv, capture_output=True, text=True, timeout=self.timeout, check=False
        )
        result = UninstallResult(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            argv=request.argv,
        )
        self.results.append(result)
        return result
