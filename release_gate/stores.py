"""File-backed stores for the three separately saved evidence streams.

- case_data/ holds immutable fixtures: vocabulary seeds, the two project gate
  definitions and the seeded approval ledger (the "project authorization"
  evidence).
- <out>/state holds the mutable runtime state for one replay: the company
  registry copy (updated by vocabulary registration), the approval ledger
  (new exception approvals), the append-only decision log and recheck records.

Every write is JSON to disk so later CLI processes / reviewers can re-read the
same evidence the gate produced.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from release_gate.model import (
    Approval,
    COMPANY_VOCAB_ID,
    COMPANY_VOCAB_SEED,
    GateRunResult,
    RecheckRecord,
)
from release_gate.vocabulary import Vocabulary, load_vocabulary, save_vocabulary

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_CASE_DIR = PACKAGE_DIR / "case_data"
DEFAULT_OUT_DIR = PACKAGE_DIR / "out" / "demo"
DEFAULT_STATE_DIR = DEFAULT_OUT_DIR / "state"


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


class CaseBundle:
    """Read-only access to the seeded case data."""

    def __init__(self, case_dir: str | Path = DEFAULT_CASE_DIR):
        self.case_dir = Path(case_dir)

    def project_path(self, project_id: str) -> Path:
        return self.case_dir / "projects" / f"{project_id}.json"

    def load_project(self, project_id: str):
        from release_gate.model import ProjectGate

        return ProjectGate.from_dict(read_json(self.project_path(project_id)))

    def scenario_spec(self) -> dict[str, Any]:
        return read_json(self.case_dir / "scenario.json")

    def company_seed_path(self) -> Path:
        return self.case_dir / COMPANY_VOCAB_SEED

    def vocabulary_path(self, relative: str) -> Path:
        return self.case_dir / relative

    def seed_approvals_path(self) -> Path:
        return self.case_dir / "ledger" / "approvals.seed.json"

    def load_seed_approvals(self) -> list[Approval]:
        data = read_json(self.seed_approvals_path())
        return [Approval.from_dict(item) for item in data["approvals"]]


class StateStore:
    """Mutable runtime state for one demo/replay."""

    def __init__(self, state_dir: str | Path = DEFAULT_STATE_DIR):
        self.state_dir = Path(state_dir)
        self.vocab_dir = self.state_dir / "vocab"
        self.ledger_dir = self.state_dir / "ledger"
        self.registry_path = self.vocab_dir / f"{COMPANY_VOCAB_ID}.json"
        self.approvals_path = self.ledger_dir / "approvals.json"
        self.decisions_path = self.state_dir / "decisions.json"
        self.rechecks_path = self.state_dir / "rechecks.json"

    def init_from_case(self, case: CaseBundle, *, force: bool = False) -> None:
        if self.state_dir.exists() and any(self.state_dir.iterdir()) and not force:
            return
        self.vocab_dir.mkdir(parents=True, exist_ok=True)
        self.ledger_dir.mkdir(parents=True, exist_ok=True)
        # Company registry starts from the v1 seed (local identifier absent).
        shutil.copyfile(case.company_seed_path(), self.registry_path)
        approvals = [approval.to_dict() for approval in case.load_seed_approvals()]
        write_json(self.approvals_path, {"ledger_version": 1, "approvals": approvals})
        write_json(self.decisions_path, {"decisions": []})
        write_json(self.rechecks_path, {"rechecks": []})

    # --- vocabulary -------------------------------------------------------

    def load_registry(self) -> Vocabulary:
        return load_vocabulary(self.registry_path)

    def save_registry(self, vocab: Vocabulary) -> None:
        save_vocabulary(vocab, self.registry_path)

    # --- approval ledger ---------------------------------------------------

    def load_approvals(self) -> list[Approval]:
        data = read_json(self.approvals_path)
        return [Approval.from_dict(item) for item in data["approvals"]]

    def save_approvals(self, approvals: list[Approval]) -> None:
        write_json(
            self.approvals_path,
            {"ledger_version": 1, "approvals": [item.to_dict() for item in approvals]},
        )

    def add_approval(self, approval: Approval) -> None:
        approvals = self.load_approvals()
        if any(item.approval_id == approval.approval_id for item in approvals):
            raise ValueError(f"Approval {approval.approval_id!r} already exists")
        approvals.append(approval)
        self.save_approvals(approvals)

    # --- decision log ------------------------------------------------------

    def append_decision(self, result: GateRunResult) -> None:
        data = read_json(self.decisions_path) if self.decisions_path.exists() else {"decisions": []}
        data.setdefault("decisions", []).append(result.to_dict())
        write_json(self.decisions_path, data)

    def load_decisions(self) -> list[dict[str, Any]]:
        if not self.decisions_path.exists():
            return []
        return read_json(self.decisions_path).get("decisions", [])

    # --- recheck records ---------------------------------------------------

    def save_rechecks(self, records: list[RecheckRecord]) -> None:
        write_json(self.rechecks_path, {"rechecks": [item.to_dict() for item in records]})

    def load_rechecks(self) -> list[dict[str, Any]]:
        if not self.rechecks_path.exists():
            return []
        return read_json(self.rechecks_path).get("rechecks", [])


def write_report_bundle(out_dir: str | Path, name: str, payload: Any) -> Path:
    path = Path(out_dir) / name
    write_json(path, payload)
    return path
