"""Persistent tracking of deploy-hook dispatch and confirmation.

When a renewed certificate is pushed to more than one integration endpoint
(one deploy-hook per endpoint), an individual hook can fail after earlier
hooks have already succeeded. On the next renewal run Certbot must be able to:

* reprocess only the deployments that are still unconfirmed,
* remember which certificate version each endpoint was actually invoked with,
* avoid registering a confirmation twice, and
* ignore instructions that belonged to an older version once the lineage has
  moved on to a newer candidate.

To make those guarantees survive a process exit, every state transition is
appended to one of three independent, append-only logs inside a single JSON
document:

* ``saves``        - a deploy instruction that was persisted before any hook
                     was invoked,
* ``calls``        - an actual invocation of one endpoint hook, recording the
                     certificate version it was asked to deploy and the result,
* ``confirmations`` - an endpoint that successfully finished the deployment.

The three logs are kept separate on purpose so that "what we intended to do",
"what we ran", and "what was confirmed" never get conflated.
"""

import json
import logging
import time
from dataclasses import dataclass
from typing import Optional

from certbot import configuration
from certbot import errors
from certbot._internal import constants
from certbot.compat import filesystem
from certbot.compat import os

logger = logging.getLogger(__name__)

SAVES = "saves"
CALLS = "calls"
CONFIRMATIONS = "confirmations"

_LOG_KEYS = (SAVES, CALLS, CONFIRMATIONS)


class DeployTrackerError(errors.Error):
    """Raised when deploy tracking state cannot be read or written."""


@dataclass(frozen=True)
class DeployInstruction:
    """A unit of work describing which cert version an endpoint should deploy.

    :ivar str instruction_id: stable identifier of the persisted instruction
    :ivar str lineage: absolute path of the lineage live directory
    :ivar str lineagename: short name of the certificate lineage
    :ivar int cert_version: archive version the instruction was created for
    :ivar str hook: the deploy-hook command (integration endpoint) to invoke
    :ivar tuple[str, ...] sans: domains/IP names carried by the certificate
    """

    instruction_id: str
    lineage: str
    lineagename: str
    cert_version: int
    hook: str
    sans: tuple[str, ...]

    @classmethod
    def from_record(cls, record: dict) -> "DeployInstruction":
        """Reconstruct an instruction from its persisted JSON record."""
        return cls(
            instruction_id=record["instruction_id"],
            lineage=record["lineage"],
            lineagename=record["lineagename"],
            cert_version=record["cert_version"],
            hook=record["hook"],
            sans=tuple(record["sans"]),
        )

    def to_record(self) -> dict:
        """Serialize the instruction to a JSON-friendly dict."""
        return {
            "instruction_id": self.instruction_id,
            "lineage": self.lineage,
            "lineagename": self.lineagename,
            "cert_version": self.cert_version,
            "hook": self.hook,
            "sans": list(self.sans),
        }


class DeployTracker:
    """Read, write and query the durable deploy-hook tracking records.

    The tracker owns a single JSON state file. Each mutation rewrites the file
    atomically, so a crash never leaves a half-written document behind.
    """

    def __init__(self, config: configuration.NamespaceConfig) -> None:
        self._state_path = os.path.join(
            config.deploy_tracker_dir, constants.DEPLOY_TRACKER_STATE_FILENAME)
        self._state: dict[str, list[dict]] = {key: [] for key in _LOG_KEYS}

    @property
    def state_path(self) -> str:
        """Absolute path of the JSON state file backing this tracker."""
        return self._state_path

    def load(self) -> "DeployTracker":
        """Load tracking records from disk, tolerating a missing state file."""
        if not os.path.exists(self._state_path):
            self._state = {key: [] for key in _LOG_KEYS}
            return self
        try:
            with open(self._state_path, encoding="utf-8") as file_h:
                loaded = json.load(file_h)
        except (OSError, ValueError) as exc:
            raise DeployTrackerError(
                f"Unable to read deploy tracking state {self._state_path}: {exc}") from exc
        # Normalize so callers can rely on every log being present.
        self._state = {key: list(loaded.get(key, [])) for key in _LOG_KEYS}
        return self

    def _persist(self) -> None:
        """Atomically write the current in-memory records to the state file."""
        state_dir = os.path.dirname(self._state_path)
        if not os.path.exists(state_dir):
            filesystem.makedirs(state_dir)
        temp_path = self._state_path + ".tmp"
        if os.path.exists(temp_path):
            os.unlink(temp_path)
        with open(temp_path, "w", encoding="utf-8") as file_h:
            json.dump(self._state, file_h, indent=2, sort_keys=True)
        filesystem.replace(temp_path, self._state_path)

    def _append(self, log_name: str, record: dict) -> dict:
        self._state[log_name].append(record)
        self._persist()
        return record

    # ------------------------------------------------------------------
    # Save log: instructions persisted before any hook is invoked.
    # ------------------------------------------------------------------
    def save_instruction(self, instruction: DeployInstruction) -> dict:
        """Persist a pending deploy instruction before dispatching it.

        Re-saving the same instruction is a no-op so retries cannot create
        duplicate entries in the save log.
        """
        if self.has_saved_instruction(instruction.instruction_id):
            logger.debug(
                "Deploy instruction %s is already saved, not re-saving.",
                instruction.instruction_id,
            )
            return self.get_save_record(instruction.instruction_id)
        record = instruction.to_record()
        record["saved_at"] = _timestamp()
        return self._append(SAVES, record)

    def has_saved_instruction(self, instruction_id: str) -> bool:
        """Return whether an instruction with this id is in the save log."""
        return any(
            record.get("instruction_id") == instruction_id
            for record in self._state[SAVES]
        )

    def get_save_record(self, instruction_id: str) -> dict:
        """Return the persisted save record for an instruction id."""
        for record in self._state[SAVES]:
            if record.get("instruction_id") == instruction_id:
                return record
        raise KeyError(instruction_id)

    def pending_instructions(self, current_version: int) -> list[DeployInstruction]:
        """Instructions still awaiting confirmation for the current version.

        Only instructions whose ``cert_version`` matches ``current_version``
        are considered current work. Instructions recorded against an older
        version are deliberately excluded: once the lineage has advanced to
        another version, a stale pending instruction must not be treated as
        the active deployment.
        """
        confirmed = {
            (record["lineage"], record["hook"])
            for record in self._state[CONFIRMATIONS]
            if record.get("cert_version") == current_version
        }
        pending: list[DeployInstruction] = []
        for record in self._state[SAVES]:
            if record.get("cert_version") != current_version:
                continue
            instruction = DeployInstruction.from_record(record)
            if (instruction.lineage, instruction.hook) in confirmed:
                continue
            pending.append(instruction)
        return pending

    # ------------------------------------------------------------------
    # Call log: every actual hook invocation and its outcome.
    # ------------------------------------------------------------------
    def record_call(self, instruction: DeployInstruction, returncode: int,
                    stdout: str, stderr: str) -> dict:
        """Record that an endpoint hook was invoked and how it finished."""
        record = instruction.to_record()
        record.update({
            "called_at": _timestamp(),
            "returncode": returncode,
            "stdout": stdout,
            "stderr": stderr,
            "succeeded": returncode == 0,
        })
        return self._append(CALLS, record)

    def calls_for(self, lineage: str, hook: str) -> list[dict]:
        """All recorded invocations of one endpoint on a lineage, newest last."""
        return [
            record for record in self._state[CALLS]
            if record.get("lineage") == lineage and record.get("hook") == hook
        ]

    def latest_cert_version_called(self, lineage: str, hook: str) -> Optional[int]:
        """Newest cert version an endpoint was actually invoked with, if any."""
        versions = [
            record["cert_version"]
            for record in self.calls_for(lineage, hook)
            if "cert_version" in record
        ]
        return max(versions) if versions else None

    # ------------------------------------------------------------------
    # Confirmation log: endpoints that completed a deployment successfully.
    # ------------------------------------------------------------------
    def confirm(self, instruction: DeployInstruction) -> dict:
        """Mark an endpoint's deployment as confirmed.

        A confirmation is registered at most once per ``(lineage, hook,
        cert_version)``; repeat confirmations are ignored so a successful
        endpoint that is retried is never double-counted.
        """
        if self.is_confirmed(instruction.lineage, instruction.hook,
                             instruction.cert_version):
            logger.debug(
                "Deployment of %s to %s for version %s already confirmed.",
                instruction.lineage, instruction.hook, instruction.cert_version,
            )
            return self.get_confirmation(instruction.lineage, instruction.hook,
                                         instruction.cert_version)
        record = instruction.to_record()
        record["confirmed_at"] = _timestamp()
        return self._append(CONFIRMATIONS, record)

    def is_confirmed(self, lineage: str, hook: str, cert_version: int) -> bool:
        """Return whether an endpoint already confirmed this exact version."""
        return any(
            record.get("lineage") == lineage
            and record.get("hook") == hook
            and record.get("cert_version") == cert_version
            for record in self._state[CONFIRMATIONS]
        )

    def get_confirmation(self, lineage: str, hook: str,
                         cert_version: int) -> dict:
        """Return the confirmation record for an endpoint/version pair."""
        for record in self._state[CONFIRMATIONS]:
            if (record.get("lineage") == lineage
                    and record.get("hook") == hook
                    and record.get("cert_version") == cert_version):
                return record
        raise KeyError((lineage, hook, cert_version))

    def confirmed_endpoints(self, lineage: str) -> list[dict]:
        """Confirmation records for a lineage, in registration order."""
        return [
            record for record in self._state[CONFIRMATIONS]
            if record.get("lineage") == lineage
        ]


def _timestamp() -> float:
    return time.time()


def build_instruction_id(lineage: str, hook: str, cert_version: int) -> str:
    """Deterministic id for an instruction.

    The id is stable across retries for the same endpoint and version but
    changes when the lineage advances, which is what lets saves be de-duplicated
    while stale instructions remain distinguishable from current work.
    """
    return f"{lineage}::{hook}::{cert_version}"
