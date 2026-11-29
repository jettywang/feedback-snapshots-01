#!/usr/bin/env python3
# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  release_cache_drill.py

<Purpose>
  Offline, self-contained deployment drill for the release link cache.

  It simulates two generations ("two layouts") of an approved supply chain
  layout on an isolated release machine, and leaves on disk the audit records
  an on-call operator needs:

    * generation 1 and generation 2 signed layouts,
    * the cached link files (bytes preserved across the rollover),
    * the side-car cache index after each generation,
    * a human-readable audit report marking every link as usable or as
      needing re-confirmation, and
    * a historical re-verification proving the old evidence still checks out
      against the layout premises that were valid when it arrived.

  Scenarios exercised:

    1. Half-finished update: the new layout is approved but only part of the
       replacement evidence has arrived.
    2. Changed eligibility: the new layout narrows which builders may sign a
       step, so an old link becomes stale while a re-confirmed link is added.
    3. Unchanged content stays usable: links still authorized under the new
       layout keep serving from the cache without any byte changes.

  Everything is generated locally from the repository's test PEM keys; no
  network or external service is required.

<Usage>
  python examples/release_cache_drill.py [output_dir]

  The default output directory is ``release-cache-drill`` under the current
  working directory.
"""

import json
import os
import shutil
import sys
from pathlib import Path

from in_toto.models._signer import (
    load_crypto_signer_from_pkcs8_file,
    load_public_key_from_file,
)
from in_toto.models.layout import Layout, Step
from in_toto.models.link import Link
from in_toto.models.metadata import Metablock
from in_toto.releasecache import ReleaseCache, layout_id

PEMS = Path(__file__).resolve().parent.parent / "tests" / "pems"


def load_keys():
    """Loads three offline builder keys from the repository test PEMs."""
    builders = {}
    for name, priv_name, pub_name in [
        ("alice", "rsa_private_unencrypted.pem", "rsa_public.pem"),
        ("bob", "ecdsa_private_unencrypted.pem", "ecdsa_public.pem"),
        ("carol", "ed25519_private_unencrypted.pem", "ed25519_public.pem"),
    ]:
        signer = load_crypto_signer_from_pkcs8_file(PEMS / priv_name)
        public = load_public_key_from_file(PEMS / pub_name)
        builders[name] = {
            "signer": signer,
            "public": public,
            "keyid": public["keyid"],
        }
    return builders


def make_layout(builders, build_signers, package_signers, threshold=1):
    """Creates a two-step layout with the given authorized builders."""
    keys = {b["keyid"]: b["public"] for b in builders.values()}
    steps = [
        Step(
            name="build",
            pubkeys=[builders[name]["keyid"] for name in build_signers],
            threshold=threshold,
        ),
        Step(
            name="package",
            pubkeys=[builders[name]["keyid"] for name in package_signers],
            threshold=1,
        ),
    ]
    layout = Layout(keys=keys, steps=steps, readme="release cache drill")
    layout.set_relative_expiration(months=6)
    return layout


def sign_layout(layout, owner):
    """Wraps a layout in a signed Metablock."""
    metablock = Metablock(signed=layout)
    metablock.create_signature(owner["signer"])
    return metablock


def make_link(signer, step_name):
    """Creates and signs a link for a step."""
    link = Metablock(
        signed=Link(
            name=step_name,
            materials={},
            products={f"{step_name}.tar": {"sha256": "0" * 64}},
            command=["./do-step", step_name],
        )
    )
    link.create_signature(signer)
    return link


def write_json(obj, path):
    """Dumps a JSON-serializable object to disk."""
    with open(path, "w", encoding="utf8") as fp:
        json.dump(obj, fp, indent=2, sort_keys=True)
        fp.write("\n")


def render_report(generation, layout, cache, historical=None):
    """Renders the on-call audit report for one generation."""
    lines = [
        f"# Release cache audit - generation {generation}",
        "",
        f"bound layout id: {cache.bound_layout_id}",
        f"layout content id (recomputed): {layout_id(layout)}",
        f"layout steps: {', '.join(layout.get_step_name_list())}",
        "",
        "| link | step | signer | status | detail |",
        "| --- | --- | --- | --- | --- |",
    ]
    for path, entry in sorted(cache.entries.items()):
        lines.append(
            f"| {path} | {entry.step_name} | "
            f"{entry.signer_keyid[:8]} | {entry.status} | {entry.detail} |"
        )

    usable = cache.usable_entries()
    reconfirm = cache.reconfirm_entries()
    lines.extend(
        [
            "",
            f"usable links: {len(usable)}",
            f"re-confirm links: {len(reconfirm)}",
            "",
        ]
    )

    if historical:
        old_id, old_evaluated = historical
        lines.extend(
            [
                f"## Historical re-verification against layout {old_id[:8]}",
                "",
                "| link | status under historical layout |",
                "| --- | --- |",
            ]
        )
        for path, entry in sorted(old_evaluated.items()):
            lines.append(f"| {path} | {entry.status} |")
        lines.append("")

    return "\n".join(lines)


def run(output_dir):
    """Runs the full two-generation drill and writes all audit records."""
    if os.path.exists(output_dir):
        shutil.rmtree(output_dir)
    os.makedirs(output_dir)

    builders = load_keys()
    alice, bob, carol = (
        builders["alice"],
        builders["bob"],
        builders["carol"],
    )

    incoming = os.path.join(output_dir, "incoming")
    os.makedirs(incoming)

    # --------------------------------------------------------------
    # Generation 1: alice and bob may build; alice packages
    # --------------------------------------------------------------
    layout_v1 = make_layout(
        builders,
        build_signers=["alice", "bob"],
        package_signers=["alice"],
    )
    sign_layout(layout_v1, alice).dump(
        os.path.join(output_dir, "layout-generation-1.link-root.layout")
    )

    cache_dir = os.path.join(output_dir, "cache")
    cache = ReleaseCache(cache_dir)

    received_v1 = {
        "build.alice": make_link(alice["signer"], "build"),
        "build.bob": make_link(bob["signer"], "build"),
        "package.alice": make_link(alice["signer"], "package"),
    }
    v1_paths = {}
    for label, link in received_v1.items():
        path = os.path.join(incoming, f"{label}.link")
        link.dump(path)
        v1_paths[label] = path
        cache.add_link(path, layout_v1)

    shutil.copy(
        cache.index_path,
        os.path.join(output_dir, "index-generation-1.json"),
    )

    # --------------------------------------------------------------
    # Generation 2: builder eligibility narrowed to alice + carol
    #   - bob's build link becomes stale (changed eligibility)
    #   - alice's links stay usable (unchanged content)
    #   - carol's replacement build link arrives (re-confirmation)
    # --------------------------------------------------------------
    layout_v2 = make_layout(
        builders,
        build_signers=["alice", "carol"],
        package_signers=["alice"],
    )
    sign_layout(layout_v2, alice).dump(
        os.path.join(output_dir, "layout-generation-2.link-root.layout")
    )

    # Half-finished update: reindex to the new layout before carol's link
    # arrives, so the missing replacement evidence is visible immediately.
    usable_half, reconfirm_half = cache.reindex(layout_v2)
    half_report = render_report("2 (half-finished update)", layout_v2, cache)
    with open(
        os.path.join(output_dir, "audit-generation-2-half.md"),
        "w",
        encoding="utf8",
    ) as fp:
        fp.write(half_report)

    # The replacement evidence from carol now arrives and is cached
    carol_link = make_link(carol["signer"], "build")
    carol_path = os.path.join(incoming, "build.carol.link")
    carol_link.dump(carol_path)
    carol_entry = cache.add_link(carol_path, layout_v2)

    usable_final, reconfirm_final = cache.reindex(layout_v2)
    shutil.copy(
        cache.index_path,
        os.path.join(output_dir, "index-generation-2.json"),
    )

    # Historical re-verification: old evidence still verifies under layout v1
    historical = cache.verify_against_layout(layout_v1)
    report = render_report(
        "2 (final)",
        layout_v2,
        cache,
        historical=(layout_id(layout_v1), historical),
    )
    with open(
        os.path.join(output_dir, "audit-generation-2-final.md"),
        "w",
        encoding="utf8",
    ) as fp:
        fp.write(report)

    summary = {
        "generation_1_layout_id": layout_id(layout_v1),
        "generation_2_layout_id": layout_id(layout_v2),
        "half_finished": {
            "usable": sorted(usable_half),
            "reconfirm": sorted(reconfirm_half),
        },
        "final": {
            "usable": sorted(usable_final),
            "reconfirm": sorted(reconfirm_final),
            "carol_replacement": carol_entry.link_path,
        },
        "historical_layout_id": layout_id(layout_v1),
        "historical_current_links": sorted(
            path
            for path, entry in historical.items()
            if entry.status == "current"
        ),
    }
    write_json(summary, os.path.join(output_dir, "drill-summary.json"))

    return summary


def main():
    output_dir = sys.argv[1] if len(sys.argv) > 1 else "release-cache-drill"
    summary = run(output_dir)
    print(f"Drill records written to: {os.path.abspath(output_dir)}")
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
