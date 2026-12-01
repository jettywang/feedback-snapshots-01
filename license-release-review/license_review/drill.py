"""Compare two review runs that only differ in artifact ordering."""

from __future__ import annotations

from typing import Any

from .engine import BatchReview


def compare_batches(original: BatchReview, swapped: BatchReview) -> dict[str, Any]:
    """Assert per-artifact conclusions are identical across the two orders."""
    original_ids = list(original.review_order)
    swapped_ids = list(swapped.review_order)

    per_artifact: list[dict[str, Any]] = []
    invariant_pass = set(original_ids) == set(swapped_ids) and original_ids != swapped_ids

    for artifact_id in original_ids:
        before = original.artifacts[artifact_id]
        after = swapped.artifacts.get(artifact_id)
        if after is None:
            per_artifact.append(
                {
                    "artifact_id": artifact_id,
                    "verdict_original": before.verdict,
                    "verdict_swapped": None,
                    "verdict_equal": False,
                    "findings_equal": False,
                    "inventory_equal": False,
                }
            )
            invariant_pass = False
            continue

        verdict_equal = (
            before.verdict == after.verdict
            and before.reusable_finding_ids == after.reusable_finding_ids
            and before.manual_finding_ids == after.manual_finding_ids
        )
        findings_equal = [f.to_dict() for f in before.findings] == [
            f.to_dict() for f in after.findings
        ]
        inventory_equal = before.header_inventory == after.header_inventory
        artifact_dict_equal = before.to_dict() == after.to_dict()

        per_artifact.append(
            {
                "artifact_id": artifact_id,
                "verdict_original": before.verdict,
                "verdict_swapped": after.verdict,
                "verdict_equal": verdict_equal,
                "findings_equal": findings_equal,
                "inventory_equal": inventory_equal,
                "full_review_equal": artifact_dict_equal,
            }
        )
        if not (verdict_equal and findings_equal and inventory_equal and artifact_dict_equal):
            invariant_pass = False

    return {
        "order_invariant_pass": invariant_pass,
        "original_batch_id": original.batch_id,
        "swapped_batch_id": swapped.batch_id,
        "original_order": original_ids,
        "swapped_order": swapped_ids,
        "per_artifact": per_artifact,
    }
