# Copyright 2026 The Sigstore Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
End-to-end offline drill for release-machine signer-material cutover.

Walks the on-call operator through the three local configuration states:

  1. one half arrives first         -> HOLD, live material untouched
  2. pair completed + approved      -> preflight READY, promote to current
  3. roll back to the previous pair -> current is restored atomically

plus a negative scenario where a complete-but-incompatible pair and an
unapproved pair stay in candidate storage while the live signer keeps running.

Run with:  python -m release_preflight.drill
Everything happens under a throwaway state tree; no network is used.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from release_preflight.pkigen import generate_orphan_key, generate_pair
from release_preflight.preflight import EXIT_APPROVAL, EXIT_COMPAT, EXIT_MISSING, Store

_MODULE_DIR = Path(__file__).resolve().parent
_PREFLIGHT_CLI = _MODULE_DIR / "preflight.py"


class DrillFailure(RuntimeError):
    """Raised when an expected drill invariant does not hold."""


def _run(root: Path, *args: str, expect: int = 0) -> tuple[int, str, str]:
    proc = subprocess.run(
        [sys.executable, str(_PREFLIGHT_CLI), "--root", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    status = "ok" if proc.returncode == expect else "UNEXPECTED"
    print(
        f"  $ release-preflight {' '.join(args)}  -> exit {proc.returncode} ({status})"
    )
    if proc.stdout.strip():
        print(_indent(proc.stdout.rstrip()))
    if proc.stderr.strip():
        print(_indent("stderr: " + proc.stderr.rstrip()))
    if proc.returncode != expect:
        raise DrillFailure(
            f"expected exit {expect} for {' '.join(args)}, got {proc.returncode}"
        )
    return proc.returncode, proc.stdout, proc.stderr


def _indent(text: str) -> str:
    return "\n".join(f"      {line}" for line in text.splitlines())


def _step(title: str) -> None:
    print(f"\n=== {title} ===")


def _current_pair(root: Path) -> str | None:
    status = Store.open(root).status()
    return status["current_pair_id"]  # type: ignore[no-any-return]


def main() -> int:
    work_root = Path(tempfile.mkdtemp(prefix="release-preflight-drill-"))
    state = work_root / "state"
    materials = work_root / "materials"
    print(f"drill workspace: {work_root}")

    v1 = generate_pair(materials / "v1", version="1.0.0")
    v2 = generate_pair(materials / "v2", version="2.0.0")
    orphan = generate_orphan_key(materials / "orphan", version="2.0.0-bad")

    _step("bootstrap: initialize store and combined-approval authority")
    _run(state, "init")
    _run(state, "gen-approval-key")

    _step("baseline pair v1: full intake, approval, promotion")
    for kind in ("signer_config", "issuer_cert", "issuer_key", "root_cert"):
        _run(
            state,
            "intake",
            "--label",
            "v1",
            "--kind",
            kind,
            "--file",
            str(v1[kind]),
            "--version",
            "1.0.0",
        )
    _run(
        state,
        "approve",
        "--label",
        "v1",
        "--approver",
        "oncall-a",
        "--expires-at",
        "2027-12-04T00:00:00+00:00",
    )
    _run(state, "preflight", "--label", "v1")
    _run(state, "promote", "--label", "v1")
    baseline_pair = _current_pair(state)
    print(f"      live pair after baseline: {baseline_pair}")

    # ------------------------------------------------------------------
    _step("state 1: only one half of v2 arrives -> HOLD, current unchanged")
    _run(
        state,
        "intake",
        "--label",
        "v2",
        "--kind",
        "signer_config",
        "--file",
        str(v2["signer_config"]),
        "--version",
        "2.0.0",
    )
    _run(state, "preflight", "--label", "v2", expect=EXIT_MISSING)
    # Promotion must be refused while the pair is incomplete.
    _run(state, "promote", "--label", "v2", expect=EXIT_MISSING)
    if _current_pair(state) != baseline_pair:
        raise DrillFailure("current pair changed while v2 was incomplete")
    print("      current signer unchanged; v2 retained as candidate only")

    _step("state 2: the rest of v2 arrives, combined approval, preflight READY")
    for kind in ("issuer_cert", "issuer_key", "root_cert"):
        _run(
            state,
            "intake",
            "--label",
            "v2",
            "--kind",
            kind,
            "--file",
            str(v2[kind]),
            "--version",
            "2.0.0",
        )
    # Complete but not yet approved -> compatibility cannot be established.
    _run(state, "preflight", "--label", "v2", expect=EXIT_COMPAT)
    _run(state, "promote", "--label", "v2", expect=EXIT_APPROVAL)
    if _current_pair(state) != baseline_pair:
        raise DrillFailure("current pair changed without a valid combined approval")
    _run(
        state,
        "approve",
        "--label",
        "v2",
        "--approver",
        "oncall-a",
        "--expires-at",
        "2027-12-04T00:00:00+00:00",
    )
    _run(state, "preflight", "--label", "v2")
    _run(state, "promote", "--label", "v2")
    v2_pair = _current_pair(state)
    if v2_pair == baseline_pair:
        raise DrillFailure("promotion did not switch current to v2")
    print(f"      live pair after promotion: {v2_pair}")

    # Negative: a fully assembled but cryptographically incompatible pair.
    _step("negative: complete but incompatible pair stays in candidate storage")
    bad = materials / "v2-bad"
    bad.mkdir()
    for kind in ("signer_config", "issuer_cert", "root_cert"):
        shutil.copy(v2[kind], bad / v1[kind].name)
    shutil.copy(orphan, bad / "issuer_key.pem")
    for kind in ("signer_config", "issuer_cert", "issuer_key", "root_cert"):
        name = {
            "signer_config": "signer_config.json",
            "issuer_cert": "issuer_cert.pem",
            "issuer_key": "issuer_key.pem",
            "root_cert": "root_cert.pem",
        }[kind]
        _run(
            state,
            "intake",
            "--label",
            "v2-bad",
            "--kind",
            kind,
            "--file",
            str(bad / name),
            "--version",
            "2.0.0-bad",
        )
    _run(
        state,
        "approve",
        "--label",
        "v2-bad",
        "--approver",
        "oncall-a",
        "--expires-at",
        "2027-12-04T00:00:00+00:00",
    )
    _run(state, "preflight", "--label", "v2-bad", expect=EXIT_COMPAT)
    _run(state, "promote", "--label", "v2-bad", expect=EXIT_COMPAT)
    if _current_pair(state) != v2_pair:
        raise DrillFailure("incompatible pair was allowed to change the live signer")
    print("      live pair still v2; incompatible material quarantined as candidate")

    # ------------------------------------------------------------------
    _step("state 3: roll back to the previous pair (v1)")
    _run(state, "rollback")
    if _current_pair(state) != baseline_pair:
        raise DrillFailure("rollback did not restore the v1 pair")
    print(f"      live pair after rollback: {_current_pair(state)}")

    _step("provenance: verify the origin of the current signer pair")
    _, stdout, _ = _run(state, "provenance", "--json")
    provenance = json.loads(stdout)
    if provenance["source"] != "candidate/v1":
        raise DrillFailure(f"unexpected provenance source {provenance['source']}")
    if not provenance["audit_chain_intact"]:
        raise DrillFailure("forensic audit chain is not intact")
    expected_versions = {kind: "1.0.0" for kind in provenance["versions"]}
    actual_versions = {
        kind: item["version"] for kind, item in provenance["versions"].items()
    }
    if actual_versions != expected_versions:
        raise DrillFailure(f"version record mismatch: {actual_versions}")
    print("      provenance points at candidate/v1 with per-material versions recorded")

    _step("final status and audit trail")
    _run(state, "status", "--json")
    print("\naudit log (newest events):")
    for line in list((state / "audit.log").read_text().splitlines())[-6:]:
        event = json.loads(line)
        print(f"      {event['event']:<20} {event['ts']}")

    print("\nDRILL PASSED")
    print(f"inspect state tree at: {state}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except DrillFailure as exc:
        print(f"\nDRILL FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)
