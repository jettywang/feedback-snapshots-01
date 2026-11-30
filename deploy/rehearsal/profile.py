"""Load adapter profiles and resolve each device sample to a handler."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple

from ncclient import manager

from .common import load_json, relative
from .offline import assert_offline_profile, forbid_network


class ProfileError(ValueError):
    pass


def _resolve_path(config_path: Path, value: str) -> Path:
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = config_path.parent.joinpath(candidate)
    return candidate.resolve()


def load_profile(config_path: Path) -> Dict[str, Any]:
    config_path = Path(config_path)
    profile = load_json(config_path)
    assert_offline_profile(profile)

    if "samples_file" not in profile:
        raise ProfileError("profile %r is missing samples_file" % profile.get("profile_id"))
    if "operation_catalog" not in profile:
        raise ProfileError("profile %r is missing operation_catalog" % profile.get("profile_id"))

    samples_path = _resolve_path(config_path, profile["samples_file"])
    operations_path = _resolve_path(config_path, profile["operation_catalog"])
    samples = load_json(samples_path)
    operations = load_json(operations_path)

    profile["_config_path"] = str(config_path)
    profile["_samples_path"] = str(samples_path)
    profile["_operations_path"] = str(operations_path)
    profile["_samples"] = samples.get("samples", [])
    profile["_operations"] = operations
    capability_profiles = samples.get("capability_profiles", {})
    for sample in profile["_samples"]:
        name = sample.get("capability_profile")
        if name not in capability_profiles:
            raise ProfileError(
                "sample %r references unknown capability profile %r"
                % (sample.get("sample_id"), name)
            )
        sample["server_capabilities"] = list(capability_profiles[name])

    receipts_value = profile.get("receipts_file")
    profile["_receipts_path"] = (
        str(_resolve_path(config_path, receipts_value)) if receipts_value else None
    )
    return profile


def declared_handler(profile: Dict[str, Any], sample: Dict[str, Any]) -> str:
    strategy = (profile.get("adapter") or {}).get("handler_strategy") or {}
    mode = strategy.get("mode")
    if mode == "fixed":
        return strategy["name"]
    if mode == "explicit":
        by_sample = strategy.get("by_sample") or {}
        if sample["sample_id"] not in by_sample:
            raise ProfileError(
                "profile %r has no handler for sample %r"
                % (profile.get("profile_id"), sample["sample_id"])
            )
        return by_sample[sample["sample_id"]]
    if mode == "sample-native":
        return sample["native_handler"]
    raise ProfileError("unknown handler_strategy.mode %r" % (mode,))


def handler_params(profile: Dict[str, Any], sample: Dict[str, Any], handler_name: str) -> Dict[str, Any]:
    params: Dict[str, Any] = {"name": handler_name}
    adapter = profile.get("adapter") or {}
    shared = adapter.get("device_params") or {}
    overrides = adapter.get("device_params_by_sample") or {}
    for source in (sample.get("device_params") or {}, shared, overrides.get(sample["sample_id"], {})):
        for key, value in source.items():
            if key != "name":
                params[key] = value
    return params


def make_handler(profile: Dict[str, Any], sample: Dict[str, Any]) -> Tuple[str, Any, Dict[str, Any]]:
    name = declared_handler(profile, sample)
    params = handler_params(profile, sample, name)
    handler = manager.make_device_handler(params)
    return name, handler, params


def operation_specs(profile: Dict[str, Any], sample: Dict[str, Any]) -> List[Dict[str, Any]]:
    catalog = profile["_operations"]
    specs = []
    for spec in catalog.get("common", []):
        specs.append(dict(spec))
    for spec in catalog.get("by_sample", {}).get(sample["sample_id"], []):
        specs.append(dict(spec))
    for spec in catalog.get("by_native_handler", {}).get(sample["native_handler"], []):
        if spec["operation_id"] not in {item["operation_id"] for item in specs}:
            specs.append(dict(spec))
    return specs
