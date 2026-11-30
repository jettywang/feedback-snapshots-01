"""Replay historical receipts without contacting a device.

Two replay modes are deliberately separate:

``pinned``
    Re-read a receipt with the handler class that captured it.  This proves
    history stays interpretable after the profile changes.

``candidate``
    Attempt the same receipt with the candidate handler.  This shows which
    historical replies would need re-interpretation if the old handler were
    abandoned.
"""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ncclient import manager
from ncclient.operations.retrieve import GetReply, GetSchemaReply
from ncclient.operations.rpc import RPCError, RPCReply

from .common import load_json, rehearsal_path, sha256_file
from .profile import handler_params, make_handler

REPLY_CLASSES = {
    "ncclient.operations.rpc.RPCReply": RPCReply,
    "ncclient.operations.retrieve.GetReply": GetReply,
    "ncclient.operations.retrieve.GetSchemaReply": GetSchemaReply,
}


def _handler_for_class(profile: Dict[str, Any], sample: Dict[str, Any], class_name: str):
    """Resolve the handler that captured a receipt under this profile.

    A generic receipt can always be re-read because the default handler ships
    everywhere.  A vendor receipt is only replayable if the current profile
    actually ships that vendor handler for the sample; otherwise the receipt
    records behaviour this profile cannot reproduce.
    """

    from .profile import declared_handler

    selected = declared_handler(profile, sample)
    selected_params = handler_params(profile, sample, selected)
    selected_handler = manager.make_device_handler(selected_params)
    if type(selected_handler).__name__ == class_name:
        return selected_handler
    if class_name == "DefaultDeviceHandler":
        return manager.make_device_handler({"name": "default"})
    raise LookupError(
        "receipt requires %s but profile %r resolves %s for sample %s"
        % (
            class_name,
            profile.get("profile_id"),
            type(selected_handler).__name__,
            sample["sample_id"],
        )
    )


def _parse_reply(handler, reply_cls, payload: str, huge_tree: bool = False) -> Dict[str, Any]:
    try:
        reply = reply_cls(payload, huge_tree=huge_tree)
        reply.set_parsing_error_transform(handler.reply_parsing_error_transform(reply_cls))
        parsed = reply
        parsed.parse()
        errors = [error.message for error in parsed.errors]
        result = {"status": "parsed", "errors": errors}
        if isinstance(parsed, GetSchemaReply):
            result["data_present"] = parsed.data is not None
            result["data_length"] = len(parsed.data or "")
        return result
    except RPCError as exc:
        return {"status": "rpc-error", "errors": [str(exc)]}
    except Exception as exc:  # noqa: BLE001 - replay records the exact failure
        return {"status": "parse-error", "error": {"type": type(exc).__name__, "message": str(exc)}}


def replay_receipts(profile: Dict[str, Any], samples: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    receipts_path_value: Optional[str] = profile.get("_receipts_path")
    if not receipts_path_value:
        return []
    return replay_manifest(Path(receipts_path_value), profile, samples)


def replay_manifest(
    receipts_path: Path,
    profile: Dict[str, Any],
    samples: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Replay a receipt manifest under the supplied profile.

    The manifest identifies the handler that captured each receipt, so the same
    corpus can be replayed after the profile changes.
    """

    manifest = load_json(receipts_path)
    sample_index = {sample["sample_id"]: sample for sample in samples}
    records = []

    for receipt in manifest.get("receipts", []):
        payload_path = receipts_path.parent.joinpath(receipt["payload"]).resolve()
        payload = payload_path.read_text(encoding="utf-8")
        sample = sample_index.get(receipt.get("sample_id"))
        if sample is None:
            sample = next(
                (
                    item
                    for item in samples
                    if receipt["operation_id"]
                    in {op["operation_id"] for op in item.get("operations", [])}
                ),
                samples[0],
            )

        reply_cls = REPLY_CLASSES[receipt["reply_class"]]
        entry: Dict[str, Any] = {
            "receipt_id": receipt["receipt_id"],
            "receipt_set": manifest.get("profile_id"),
            "sample_id": sample["sample_id"],
            "operation_id": receipt["operation_id"],
            "method": receipt["method"],
            "captured_profile": receipt["captured_profile"],
            "captured_handler_class": receipt["captured_handler_class"],
            "reply_class": receipt["reply_class"],
            "payload": str(payload_path.relative_to(rehearsal_path())),
            "payload_sha256": sha256_file(payload_path),
            "notes": receipt.get("notes"),
        }

        try:
            pinned_handler = _handler_for_class(profile, sample, receipt["captured_handler_class"])
            entry["pinned"] = _parse_reply(pinned_handler, reply_cls, payload)
        except LookupError as exc:
            entry["pinned"] = {"status": "unavailable", "error": str(exc)}

        generic_handler = manager.make_device_handler({"name": "default"})
        entry["generic_fallback"] = _parse_reply(generic_handler, reply_cls, payload)

        handler_name, candidate_handler, _params = make_handler(profile, sample)
        if type(candidate_handler).__name__ == receipt["captured_handler_class"]:
            entry["candidate"] = dict(entry["pinned"])
            entry["candidate"]["same_handler"] = True
        else:
            entry["candidate"] = _parse_reply(candidate_handler, reply_cls, payload)
            entry["candidate"]["same_handler"] = False
        entry["candidate"]["handler"] = type(candidate_handler).__name__
        records.append(entry)

    return records
