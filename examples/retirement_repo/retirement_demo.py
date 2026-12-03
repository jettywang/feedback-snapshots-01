#!/usr/bin/env python3
"""End-to-end retirement exercise driven against ``retirement_repo``.

The exercise builds one minimal local repository with two delegated target
roles (``legacy`` and ``current``) and walks through three generations:

  gen-1  initial content, both download items installable
  gen-2  retirement staged but the publish is interrupted before timestamp;
         clients must keep observing gen-1
  gen-3  approved retirement published; the legacy item disappears, the
         current item stays installable and the signed retirement record
         explains what was stopped and why

Every generation is archived offline and independently audited afterwards.
"""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

from tuf.api.metadata import Metadata, Root, Targets
from tuf.ngclient import Updater
from tuf.ngclient.config import UpdaterConfig

from examples.retirement_repo.retirement_repo import (
    CURRENT_TARGET,
    GENERATION_INITIAL,
    GENERATION_INTERRUPTED,
    GENERATION_PUBLISHED,
    LEGACY_TARGET,
    RETIREMENT_LOG_PATH,
    ROLE_CURRENT,
    ROLE_LEGACY,
    LocalFetcher,
    LocalTufRepository,
)

# Hard-coded expectations make the exercise self-checking.
EXPECTED = {
    GENERATION_INITIAL: {
        LEGACY_TARGET: True,
        CURRENT_TARGET: True,
        RETIREMENT_LOG_PATH: None,
    },
    GENERATION_INTERRUPTED: {
        LEGACY_TARGET: True,
        CURRENT_TARGET: True,
        RETIREMENT_LOG_PATH: None,
    },
    GENERATION_PUBLISHED: {
        LEGACY_TARGET: False,
        CURRENT_TARGET: True,
        RETIREMENT_LOG_PATH: True,
    },
}


def run_client(
    repo: LocalTufRepository, work_dir: Path, label: str
) -> dict:
    """Run the real ngclient workflow and report what it observes."""
    client_dir = work_dir / f"client-{label}"
    metadata_cache = client_dir / "metadata"
    target_cache = client_dir / "downloads"
    metadata_cache.mkdir(parents=True, exist_ok=True)
    target_cache.mkdir(parents=True, exist_ok=True)

    bootstrap = (repo.metadata_dir / "root.json").read_bytes()
    config = UpdaterConfig(prefix_targets_with_hash=False)
    updater = Updater(
        metadata_dir=str(metadata_cache),
        metadata_base_url="https://repo.example/metadata/",
        target_base_url="https://repo.example/targets/",
        target_dir=str(target_cache),
        fetcher=LocalFetcher(repo.metadata_dir, repo.targets_dir),
        config=config,
        bootstrap=bootstrap,
    )
    updater.refresh()

    observed: dict[str, dict | None] = {}
    for target_path in (LEGACY_TARGET, CURRENT_TARGET, RETIREMENT_LOG_PATH):
        info = updater.get_targetinfo(target_path)
        if info is None:
            observed[target_path] = None
            continue

        downloaded = updater.find_cached_target(info)
        if downloaded is None:
            downloaded = updater.download_target(info)
        observed[target_path] = {
            "length": info.length,
            "hashes": info.hashes,
            "downloaded_to": downloaded,
        }

    return observed


def assert_observation(label: str, observed: dict) -> None:
    for target_path, should_exist in EXPECTED[label].items():
        exists = observed[target_path] is not None
        if should_exist is None:
            # Record may or may not exist yet; only fixed targets are asserted
            # before the retirement is published.
            continue
        if exists != should_exist:
            raise AssertionError(
                f"{label}: expected {target_path} presence={should_exist}, "
                f"got {exists}"
            )


def audit_generation(repo: LocalTufRepository, label: str) -> dict:
    """Offline audit of an archived generation without using the Updater.

    Re-derives the trust chain from the archived root, verifies each role
    signature, checks the snapshot pins, confirms the retired bytes can still
    be hash-checked from the archive and validates the retirement record.
    """
    archive = repo.archive_dir / label
    metadata_dir = archive / "metadata"
    targets_dir = archive / "targets"

    root_md = Metadata.from_file(str(metadata_dir / "root.json"))
    root: Root = root_md.signed
    report: dict = {"generation": label, "roles": {}, "targets": {}}

    role_chain = {
        "timestamp": Metadata.from_file(
            str(metadata_dir / "timestamp.json")
        ),
        "snapshot": Metadata.from_file(str(metadata_dir / "snapshot.json")),
        "targets": Metadata.from_file(str(metadata_dir / "targets.json")),
        ROLE_LEGACY: Metadata.from_file(
            str(metadata_dir / f"{ROLE_LEGACY}.json")
        ),
        ROLE_CURRENT: Metadata.from_file(
            str(metadata_dir / f"{ROLE_CURRENT}.json")
        ),
    }

    for role in ("timestamp", "snapshot", "targets"):
        root.verify_delegate(
            role,
            role_chain[role].signed_bytes,
            role_chain[role].signatures,
        )
    delegator: Targets = role_chain["targets"].signed
    for role in (ROLE_LEGACY, ROLE_CURRENT):
        delegator.verify_delegate(
            role, role_chain[role].signed_bytes, role_chain[role].signatures
        )

    timestamp = role_chain["timestamp"].signed
    snapshot = role_chain["snapshot"].signed
    bound_snapshot = timestamp.snapshot_meta.version
    if bound_snapshot != snapshot.version:
        raise AssertionError(
            f"{label}: timestamp binds snapshot v{bound_snapshot}, archive "
            f"has v{snapshot.version}"
        )

    for role in ("targets", ROLE_LEGACY, ROLE_CURRENT):
        pinned = snapshot.meta[f"{role}.json"].version
        actual = role_chain[role].signed.version
        if pinned != actual:
            raise AssertionError(
                f"{label}: snapshot pins {role} v{pinned}, archive has "
                f"v{actual}"
            )
        report["roles"][role] = actual
    report["roles"]["snapshot"] = snapshot.version
    report["roles"]["timestamp"] = timestamp.version

    for role in (ROLE_LEGACY, ROLE_CURRENT):
        for path, info in role_chain[role].signed.targets.items():
            target_file = targets_dir / path
            with open(target_file, "rb") as handle:
                info.verify_length_and_hashes(handle)
            report["targets"][path] = "hash-verified"

    record_path = targets_dir / RETIREMENT_LOG_PATH
    if record_path.exists():
        record = json.loads(record_path.read_text())
        targets_md = role_chain["targets"].signed
        info = targets_md.targets[RETIREMENT_LOG_PATH]
        with open(record_path, "rb") as handle:
            info.verify_length_and_hashes(handle)
        report["retirement_record"] = {
            "signed_by": "targets",
            "retired": [
                entry["target_path"] for entry in record["retired_targets"]
            ],
            "still_available": [
                entry["target_path"]
                for entry in record["still_available_targets"]
            ],
        }

        # Offline re-check of a retired item: even when the bytes are no
        # longer live, an archived copy plus its last signed TargetFile prove
        # exactly what used to be distributed.
        for entry in record["retired_targets"]:
            path = entry["target_path"]
            archived = targets_dir / path
            if archived.exists():
                from tuf.api.metadata import TargetFile

                TargetFile(
                    length=entry["last_known_length"],
                    hashes=entry["last_known_hashes"],
                    path=path,
                ).verify_length_and_hashes(archived.read_bytes())
                report["targets"][path] = "retired, archive hash-verified"
    else:
        report["retirement_record"] = None

    return report


def print_header(title: str) -> None:
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-dir",
        type=Path,
        default=Path("retirement-demo-repo"),
        help="working directory for the local repository",
    )
    args = parser.parse_args()

    if args.repo_dir.exists():
        shutil.rmtree(args.repo_dir)
    work_dir = args.repo_dir
    repo = LocalTufRepository(work_dir)

    print_header("1. Build generation 1 (two delegated target roles)")
    repo.build_initial()
    print(f"repository: {repo.dir}")
    print(f"targets:    {LEGACY_TARGET}, {CURRENT_TARGET}")

    print_header("2. Client observes generation 1")
    observed_initial = run_client(repo, work_dir, GENERATION_INITIAL)
    assert_observation(GENERATION_INITIAL, observed_initial)
    print(json.dumps(observed_initial, indent=2, sort_keys=True))
    repo.archive_generation(GENERATION_INITIAL)

    print_header(
        "3. Stage retirement but interrupt before timestamp (generation 2)"
    )
    interrupted = repo.publish_generation(
        GENERATION_INTERRUPTED, [LEGACY_TARGET], interrupt=True
    )
    print(json.dumps(interrupted, indent=2, sort_keys=True))

    print_header("4. Client still observes the previous generation")
    observed_interrupted = run_client(
        repo, work_dir, GENERATION_INTERRUPTED
    )
    assert_observation(GENERATION_INTERRUPTED, observed_interrupted)
    print(json.dumps(observed_interrupted, indent=2, sort_keys=True))

    print_header("5. Publish approved retirement (generation 3)")
    published = repo.publish_generation(
        GENERATION_PUBLISHED, [LEGACY_TARGET], interrupt=False
    )
    print(json.dumps(published, indent=2, sort_keys=True))

    print_header("6. Client observes retirement and surviving target")
    observed_published = run_client(repo, work_dir, GENERATION_PUBLISHED)
    assert_observation(GENERATION_PUBLISHED, observed_published)
    print(json.dumps(observed_published, indent=2, sort_keys=True))

    print_header("7. Offline audit of every archived generation")
    audits = {}
    for label in (
        GENERATION_INITIAL,
        GENERATION_INTERRUPTED,
        GENERATION_PUBLISHED,
    ):
        audits[label] = audit_generation(repo, label)
        print(f"-- {label}")
        print(json.dumps(audits[label], indent=2, sort_keys=True))

    print_header("All checks passed")
    print(f"live repository : {repo.metadata_dir}")
    print(f"offline archive : {repo.archive_dir}")


if __name__ == "__main__":
    main()
