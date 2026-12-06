#!/usr/bin/env python
"""Versioned review lineage for python-registry.

This module is the reproducible review entry point built on top of the
existing high-level :mod:`Registry.Registry` data API.  It keeps three kinds
of identity bound to every review report:

1. the exact *decoding configuration* (a registered, content-hashed rule pack
   plus the concrete decoder spec applied to each value);
2. the *visible-field rules* (role based projections that decide which derived
   fields and raw evidence may be viewed);
3. the *raw material identity* (SHA-256 and size of the exact hive bytes that
   were parsed, plus a safe basename).

Reports are immutable JSON documents that pin a rule-pack version.  Replaying
a report only resolves its pinned pack from the local rule registry:

* when the pinned pack is registered and its hash matches, the material is
  re-read with the *old* rules and the stored outcome is checked;
* when the pinned pack is missing locally, replay returns
  ``rules-missing`` and never falls back to a newer pack, so a new
  interpretation is never guessed back into an old report.

The comparison layer separates a *rule change* (same raw bytes, different
approved interpretation) from an *evidence change* (different raw material
hash / value bytes, same rules).

The module has no third-party dependencies and keeps the legacy
``Registry.Registry(path).root().value(name).value()/raw_data()`` calls
unchanged as the reading layer.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import io
import json
import os
import struct
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .Registry import (
    Registry as RegistryReader,
    RegistryKeyNotFoundException,
    RegistryValueNotFoundException,
)
from . import _version_ as PY_REGISTRY_VERSION

MODULE_NAME = "Registry.ReviewLineage"
MODULE_VERSION = "1.0.0"

SCHEMA_REPORT = "python-registry.review-report/v1"
SCHEMA_PACK = "python-registry.review-rule-pack/v1"
SCHEMA_REGISTRY = "python-registry.review-rule-registry/v1"
SCHEMA_COMPARISON = "python-registry.review-comparison/v1"

STATUS_DECODED = "decoded"
STATUS_UNRECOGNIZED = "unrecognized_type"
STATUS_TYPE_MISMATCH = "type_mismatch"
STATUS_DECODE_ERROR = "decode_error"
STATUS_KEY_NOT_FOUND = "key-not-found"
STATUS_VALUE_NOT_FOUND = "value-not-found"

REPLAY_REPLAYED = "replayed"
REPLAY_RULES_MISSING = "rules-missing"
REPLAY_CONFIG_MISMATCH = "config-mismatch"
REPLAY_MATERIAL_MISSING = "material-missing"

DEFAULT_RULES_DIRNAME = "review_rules"
DEFAULT_CASE_DIRNAME = "review_case"

SCENARIO_PACK_ID = "approved-registry-decoding"
SCENARIO_V1_VERSION = "2025.06.01-v1-legacy"
SCENARIO_V2_VERSION = "2026.12.01-v2-current"
SCENARIO_CLOCK = "2026-12-07T09:00:00+08:00"
ARCHIVED_V0_VERSION = "2024.11.01-v0-archived"
ARCHIVED_CLOCK = "2024-11-20T10:30:00+08:00"

SCENARIO_TARGETS = [
    ("TimeZoneInformation", "TimeZoneKeyName"),
    ("TimeZoneInformation", "StandardName"),
]

SEED_HIVE_REL = Path("tests") / "reg_samples" / "issue22.hive"
SEED_HIVE_MD5 = "0f8f1276f2a4fafc03b2a31775898800"
CASE_A_NAME = "lineage-case-a.hive"
CASE_B_NAME = "lineage-case-b.hive"
CASE_A_TIMEZONE_TEXT = "W. Europe Standard Time"
CASE_B_TIMEZONE_TEXT = "E. Europe Standard Time"

# Built-in visibility policy used for reports that do not embed a pack with
# explicit field rules (for example the archived v0 boundary fixture).
DEFAULT_FIELD_POLICIES = {
    "compliance": {
        "report_fields": [
            "report_schema", "report_id", "generated_at", "tool",
            "material", "rule_config", "scope", "entries", "summary",
        ],
        "material_fields": ["label", "name", "sha256", "size", "hive_internal_name"],
        "rule_config_fields": ["pack_id", "rule_version", "title", "config_sha256"],
        "entry_fields": [
            "key_path", "value_name", "selector", "type_code", "type_name",
            "raw_sha256", "status", "reason", "rule_id", "decoder",
            "interpretation", "decoded_value",
        ],
    },
    "forensic": {
        "report_fields": [
            "report_schema", "report_id", "generated_at", "tool",
            "material", "rule_config", "scope", "entries", "summary",
        ],
        "material_fields": ["label", "name", "source_path", "sha256", "size", "hive_internal_name"],
        "rule_config_fields": ["pack_id", "rule_version", "title", "config_sha256", "pack"],
        "entry_fields": [
            "key_path", "value_name", "selector", "type_code", "type_name",
            "raw_sha256", "raw_bytes_b64", "status", "reason", "rule_id",
            "decoder", "interpretation", "decoded_value", "decode_error",
        ],
    },
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def default_repo_root():
    """Return the repository root that contains the ``Registry`` package."""
    return Path(__file__).resolve().parent.parent


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    return sha256_hex(Path(path).read_bytes())


def md5_hex(data):
    return hashlib.md5(data).hexdigest()


def canonical_json(obj):
    """Deterministic JSON encoding used for configuration/report identities."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def config_sha256(pack):
    """Content identity of a rule pack: SHA-256 of its canonical JSON."""
    return sha256_hex(canonical_json(pack).encode("utf-8"))


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def safe_basename(name):
    """Return only the file name component, tolerating Windows separators on macOS."""
    if name is None:
        return None
    text = str(name).replace("\\", "/")
    text = text.rstrip("/")
    return text.split("/")[-1] if text else ""


def b64_bytes(data):
    return base64.b64encode(bytes(data)).decode("ascii")


def write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return path


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Target:
    """A reviewed value location: registry key path and value name."""

    key_path: str
    value_name: str = ""

    def as_dict(self):
        return {"key_path": self.key_path, "value_name": self.value_name}

    @classmethod
    def coerce(cls, target):
        if isinstance(target, cls):
            return target
        if isinstance(target, dict):
            return cls(target.get("key_path", ""), target.get("value_name", ""))
        if isinstance(target, (tuple, list)):
            return cls(target[0], target[1] if len(target) > 1 else "")
        text = str(target)
        if "=" in text:
            key_path, value_name = text.split("=", 1)
            return cls(key_path.strip(), value_name.strip())
        return cls(text, "")


# ---------------------------------------------------------------------------
# Registered rule packs
# ---------------------------------------------------------------------------

class RuleRegistry:
    """The local set of registered decoding configurations."""

    def __init__(self, rules_dir, packs, index=None):
        self.rules_dir = Path(rules_dir)
        self.packs = list(packs)
        self.index = index

    def get(self, pack_id=None, rule_version=None, config_sha256=None):
        for pack in self.packs:
            if pack_id is not None and pack.get("pack_id") != pack_id:
                continue
            if rule_version is not None and pack.get("rule_version") != rule_version:
                continue
            if config_sha256 is not None and config_sha256 != config_sha256(pack):
                continue
            return pack
        return None

    def versions(self):
        return [pack.get("rule_version") for pack in self.packs]

    def __len__(self):
        return len(self.packs)


def resolve_rules_dir(rules_dir=None, repo_root=None):
    if rules_dir is not None:
        return Path(rules_dir)
    env_dir = os.environ.get("PYREG_REVIEW_RULES")
    if env_dir:
        return Path(env_dir)
    root = Path(repo_root) if repo_root is not None else default_repo_root()
    return root / DEFAULT_RULES_DIRNAME


def load_rule_pack(path):
    pack = read_json(path)
    if not isinstance(pack, dict):
        raise ValueError("rule pack must be a JSON object: %s" % path)
    for required in ("pack_id", "rule_version", "rules"):
        if required not in pack:
            raise ValueError("rule pack %s is missing %r" % (path, required))
    if not isinstance(pack["rules"], list):
        raise ValueError("rule pack %s has invalid 'rules' list" % path)
    return pack


def load_rule_registry(rules_dir=None, repo_root=None):
    """Load the registered packs from a local configuration directory.

    A ``registry.json`` index explicitly registers packs; without it every
    ``rule-pack-*.json`` / ``*.json`` (except the index) is loaded.
    """
    rules_dir = resolve_rules_dir(rules_dir, repo_root)
    index_path = rules_dir / "registry.json"
    packs = []
    index = None
    if index_path.is_file():
        index = read_json(index_path)
        for entry in index.get("packs", []):
            pack_file = entry.get("file")
            if not pack_file:
                continue
            pack = load_rule_pack(rules_dir / pack_file)
            packs.append(pack)
    else:
        for path in sorted(rules_dir.glob("*.json")):
            if path.name == "registry.json":
                continue
            packs.append(load_rule_pack(path))
    return RuleRegistry(rules_dir, packs, index)


# ---------------------------------------------------------------------------
# Material handling and legacy read layer
# ---------------------------------------------------------------------------

def load_material_bytes(material):
    """Normalize a path / bytes / file-like material to ``(data, ref, name)``."""
    if isinstance(material, (bytes, bytearray)):
        return bytes(material), None, "in-memory-hive"
    if hasattr(material, "read"):
        data = material.read()
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("material file-like must return bytes")
        name = getattr(material, "name", None)
        return bytes(data), name, safe_basename(name) if name else "stream-hive"
    path = Path(os.fspath(material))
    data = path.read_bytes()
    return data, str(path), path.name


def resolve_review_key(registry, key_path):
    """Resolve a selector key path against a Registry reader.

    The shipped case hive stores its values on the root key whose own name is
    ``TimeZoneInformation``; ``Registry.open()`` only walks subkeys, so the
    root identity is accepted as a selector here.
    """
    root = registry.root()
    wanted = (key_path or "").strip()
    if wanted in ("", ".", "(root)", "/", "\\"):
        return root, root.path()
    try:
        return registry.open(wanted), wanted
    except RegistryKeyNotFoundException:
        if wanted.lower() in {root.name().lower(), root.path().lower()}:
            return root, root.path()
        raise


def find_review_value(registry, target):
    """Return ``(key, RegistryValue or None, error_status or None)``."""
    try:
        key, canonical_path = resolve_review_key(registry, target.key_path)
    except RegistryKeyNotFoundException:
        return None, None, STATUS_KEY_NOT_FOUND
    try:
        value = key.value(target.value_name)
    except RegistryValueNotFoundException:
        return key, None, STATUS_VALUE_NOT_FOUND
    return key, value, None


# ---------------------------------------------------------------------------
# Configurable decoders (the concrete decoding configuration)
# ---------------------------------------------------------------------------

def decode_native(value, options):
    return value.value()


def decode_utf16le_text(value, options):
    raw = value.raw_data()
    encoding = options.get("encoding", "utf-16-le")
    text = raw.decode(encoding)
    if options.get("strip_trailing_nul", True):
        text = text.rstrip("\x00")
    max_bytes = options.get("max_bytes")
    if max_bytes is not None and len(raw) > int(max_bytes):
        raise ValueError("decoder input %d bytes exceeds max_bytes %s" % (len(raw), max_bytes))
    return text


def decode_dword_le(value, options):
    raw = value.raw_data()
    fmt = "<i" if options.get("signed", False) else "<I"
    return struct.unpack_from(fmt, raw, 0)[0]


def decode_qword_le(value, options):
    raw = value.raw_data()
    fmt = "<q" if options.get("signed", False) else "<Q"
    return struct.unpack_from(fmt, raw, 0)[0]


DECODERS = {
    "native": decode_native,
    "utf16le_text": decode_utf16le_text,
    "dword_le": decode_dword_le,
    "qword_le": decode_qword_le,
}


def _selector_matches(rule_selector, target):
    rule_selector = rule_selector or {}
    rule_key = str(rule_selector.get("key_path", "") or "").strip().lower()
    rule_name = str(rule_selector.get("value_name", "") or "").strip().lower()
    target_key = str(target.key_path or "").strip().lower()
    target_name = str(target.value_name or "").strip().lower()
    return rule_key == target_key and rule_name == target_name


def applied_rule_signature(entry):
    """Identity of the concrete interpretation applied to one value."""
    if entry.get("status") != STATUS_DECODED and entry.get("rule_id") is None:
        return None
    return canonical_json({
        "rule_id": entry.get("rule_id"),
        "decoder": entry.get("decoder"),
        "interpretation": entry.get("interpretation"),
    })


def interpret_value(registry_value, pack, target):
    """Apply one registered pack to a single legacy ``RegistryValue``."""
    type_code = registry_value.value_type()
    type_name = registry_value.value_type_str()
    raw = registry_value.raw_data()
    entry = {
        "key_path": target.key_path,
        "value_name": target.value_name,
        "selector": target.as_dict(),
        "type_code": type_code,
        "type_name": type_name,
        "raw_sha256": sha256_hex(raw),
        "raw_bytes_b64": b64_bytes(raw),
        "status": STATUS_UNRECOGNIZED,
        "reason": None,
        "rule_id": None,
        "decoder": None,
        "interpretation": None,
        "decoded_value": None,
        "decode_error": None,
    }

    matched_rule = None
    for rule in pack.get("rules", []):
        if _selector_matches(rule.get("selector"), target):
            matched_rule = rule
            break

    pack_version = pack.get("rule_version")
    if matched_rule is None:
        entry["reason"] = (
            "rule pack %s registers no approved interpretation for %s\\%s; "
            "observed type %s (0x%x) is therefore an unrecognized type under this configuration"
            % (pack_version, target.key_path, target.value_name, type_name, type_code)
        )
        return entry

    expected_type = matched_rule.get("expected_type_code")
    if expected_type is not None and int(expected_type) != int(type_code):
        entry["status"] = STATUS_TYPE_MISMATCH
        entry["reason"] = (
            "rule %s binds expected type code %s but the material declares %s (0x%x); "
            "derived payload is withheld"
            % (matched_rule.get("rule_id"), expected_type, type_name, type_code)
        )
        entry["rule_id"] = matched_rule.get("rule_id")
        return entry

    decoder_spec = matched_rule.get("decoder") or {"kind": "native", "options": {}}
    decoder_kind = decoder_spec.get("kind", "native")
    decoder_options = decoder_spec.get("options") or {}
    decoder_func = DECODERS.get(decoder_kind)
    entry["rule_id"] = matched_rule.get("rule_id")
    entry["decoder"] = {"kind": decoder_kind, "options": copy.deepcopy(decoder_options)}
    entry["interpretation"] = copy.deepcopy(matched_rule.get("interpretation"))
    if decoder_func is None:
        entry["status"] = STATUS_DECODE_ERROR
        entry["decode_error"] = "unknown decoder kind: %r" % decoder_kind
        entry["reason"] = entry["decode_error"]
        return entry
    try:
        decoded = decoder_func(registry_value, decoder_options)
    except Exception as exc:  # decoding failures are recorded, never fatal to the report
        entry["status"] = STATUS_DECODE_ERROR
        entry["decode_error"] = "%s: %s" % (type(exc).__name__, exc)
        entry["reason"] = entry["decode_error"]
        return entry

    entry["status"] = STATUS_DECODED
    entry["decoded_value"] = decoded
    return entry


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def _material_identity(data, source_ref, display_name, label, reader=None):
    identity = {
        "label": label or safe_basename(source_ref or display_name),
        "name": safe_basename(source_ref or display_name),
        "sha256": sha256_hex(data),
        "size": len(data),
        "hive_internal_name": None,
    }
    if source_ref is not None:
        identity["source_path"] = source_ref
    if reader is not None:
        try:
            identity["hive_internal_name"] = reader.hive_name()
        except Exception:
            identity["hive_internal_name"] = None
    return identity


def content_report_id(material, rule_config, targets):
    basis = canonical_json({
        "material_sha256": material.get("sha256"),
        "material_size": material.get("size"),
        "material_name": material.get("name"),
        "pack_id": rule_config.get("pack_id"),
        "rule_version": rule_config.get("rule_version"),
        "config_sha256": rule_config.get("config_sha256"),
        "targets": [Target.coerce(t).as_dict() for t in targets],
    })
    return "RPT-" + sha256_hex(basis.encode("utf-8"))[:16]


def review_material(material, pack, targets, *, label=None, source_path=None, generated_at=None):
    """Review one raw material with one registered rule pack.

    ``material`` may be a path, bytes or a file-like object.  The exact bytes
    hashed into the report are the same bytes handed to the legacy
    ``Registry`` reader, so material identity and parsed fields share one
    source.
    """
    target_list = [Target.coerce(t) for t in targets]
    data, default_ref, display_name = load_material_bytes(material)
    reader = RegistryReader(io.BytesIO(data))

    material_identity = _material_identity(
        data, source_path if source_path is not None else default_ref,
        display_name, label, reader=reader,
    )

    entries = []
    for target in target_list:
        _key, registry_value, error_status = find_review_value(reader, target)
        if error_status is not None:
            entries.append({
                "key_path": target.key_path,
                "value_name": target.value_name,
                "selector": target.as_dict(),
                "type_code": None,
                "type_name": None,
                "raw_sha256": None,
                "raw_bytes_b64": None,
                "status": error_status,
                "reason": "requested %s\\%s is not present in the material"
                          % (target.key_path, target.value_name),
                "rule_id": None,
                "decoder": None,
                "interpretation": None,
                "decoded_value": None,
                "decode_error": None,
            })
            continue
        entries.append(interpret_value(registry_value, pack, target))

    rule_config = {
        "pack_id": pack.get("pack_id"),
        "rule_version": pack.get("rule_version"),
        "title": pack.get("title"),
        "status": pack.get("status"),
        "config_sha256": config_sha256(pack),
        "pack": copy.deepcopy(pack),
    }
    summary = Counter(entry["status"] for entry in entries)
    report = {
        "report_schema": SCHEMA_REPORT,
        "report_id": None,
        "generated_at": generated_at or now_iso(),
        "tool": {
            "module": MODULE_NAME,
            "version": MODULE_VERSION,
            "python_registry": PY_REGISTRY_VERSION,
        },
        "material": material_identity,
        "rule_config": rule_config,
        "scope": {"targets": [target.as_dict() for target in target_list]},
        "entries": entries,
        "summary": dict(summary),
    }
    report["report_id"] = content_report_id(
        report["material"], report["rule_config"], target_list
    )
    return report


def write_report(report, path):
    return write_json(path, report)


def read_report(path):
    return read_json(path)


# ---------------------------------------------------------------------------
# Visible-field projection / authorization
# ---------------------------------------------------------------------------

def view_report(report, role="compliance"):
    """Project a full report through the pack's visible-field rules."""
    pack = (report.get("rule_config") or {}).get("pack") or {}
    roles = (pack.get("field_rules") or {}).get("roles") or {}
    policy = roles.get(role) or DEFAULT_FIELD_POLICIES.get(role) or DEFAULT_FIELD_POLICIES["compliance"]

    view = {}
    for field in policy.get("report_fields", []):
        if field in report:
            view[field] = copy.deepcopy(report[field])

    material = view.get("material")
    if isinstance(material, dict):
        view["material"] = {
            field: copy.deepcopy(material[field])
            for field in policy.get("material_fields", [])
            if field in material
        }

    rule_config = view.get("rule_config")
    if isinstance(rule_config, dict):
        projected_rc = {
            field: copy.deepcopy(rule_config[field])
            for field in policy.get("rule_config_fields", [])
            if field in rule_config
        }
        if role == "compliance" and isinstance(rule_config.get("pack"), dict):
            # The auditable decoding rules are visible; the full pack body
            # (including the visibility policy itself) stays in the archive.
            projected_rc["rules"] = copy.deepcopy(rule_config["pack"].get("rules", []))
            projected_rc["decoding_policy"] = copy.deepcopy(
                rule_config["pack"].get("decoding_policy", {})
            )
        view["rule_config"] = projected_rc

    if isinstance(view.get("entries"), list):
        view["entries"] = [
            {
                field: copy.deepcopy(entry[field])
                for field in policy.get("entry_fields", [])
                if field in entry
            }
            for entry in report.get("entries", [])
        ]
    return view


def visible_derived_results(report, role="compliance"):
    return view_report(report, role).get("entries", [])


# ---------------------------------------------------------------------------
# Replay against pinned rules
# ---------------------------------------------------------------------------

def _candidate_material_paths(report, repo_root, material_root):
    material = report.get("material", {})
    source_path = material.get("source_path")
    candidates = []
    if material_root is not None and source_path:
        candidates.append(Path(material_root) / source_path)
    if repo_root is not None and source_path:
        candidates.append(Path(repo_root) / source_path)
    if source_path:
        candidates.append(Path(source_path))
    name = material.get("name")
    if name:
        candidates.append(Path(name))
    return [path for path in candidates if path is not None]


def replay_report(report, rules_dir=None, repo_root=None, material_root=None):
    """Re-check a stored report using exactly the rule pack it pinned.

    Returns a result dict with ``replay_status``.  A missing pinned pack is an
    independent terminal state: the stored historical view is returned but
    no newer configuration is used to recompute anything.
    """
    registry = load_rule_registry(rules_dir=rules_dir, repo_root=repo_root)
    rule_config = report.get("rule_config", {})
    required = {
        "pack_id": rule_config.get("pack_id"),
        "rule_version": rule_config.get("rule_version"),
        "config_sha256": rule_config.get("config_sha256"),
    }
    base = {
        "report_id": report.get("report_id"),
        "replay_status": None,
        "recomputed": False,
        "matches_historical": None,
        "required_rule_config": required,
        "available_rule_versions": registry.versions(),
    }

    pack = registry.get(
        pack_id=required["pack_id"],
        rule_version=required["rule_version"],
    )
    if pack is None:
        base["replay_status"] = REPLAY_RULES_MISSING
        base["message"] = (
            "the local rule registry does not contain the exact configuration "
            "%s pinned by the historical report; the stored report remains "
            "readable but is not recomputed with the current rules"
            % required["rule_version"]
        )
        base["stored_report"] = report
        return base

    if config_sha256(pack) != required["config_sha256"]:
        base["replay_status"] = REPLAY_CONFIG_MISMATCH
        base["message"] = (
            "registered pack %s has content hash %s but the report pins %s"
            % (required["rule_version"], config_sha256(pack), required["config_sha256"])
        )
        return base

    material_data = None
    material_path = None
    expected_sha = report.get("material", {}).get("sha256")
    for candidate in _candidate_material_paths(report, repo_root, material_root):
        try:
            if candidate.is_file():
                data = candidate.read_bytes()
                if sha256_hex(data) == expected_sha:
                    material_data = data
                    material_path = candidate
                    break
        except OSError:
            continue
    if material_data is None:
        base["replay_status"] = REPLAY_MATERIAL_MISSING
        base["message"] = "no local material matching sha256 %s was found" % expected_sha
        return base

    targets = report.get("scope", {}).get("targets", [])
    recomputed = review_material(
        material_path,
        pack,
        targets,
        label=report.get("material", {}).get("label"),
        source_path=report.get("material", {}).get("source_path"),
        generated_at=report.get("generated_at"),
    )

    entry_checks = []
    stored_entries = report.get("entries", [])
    for index, stored in enumerate(stored_entries):
        recomputed_entry = (
            recomputed["entries"][index] if index < len(recomputed["entries"]) else {}
        )
        compared_fields = [
            "key_path", "value_name", "type_code", "type_name",
            "raw_sha256", "status", "rule_id", "decoded_value",
        ]
        mismatches = {}
        for field in compared_fields:
            if stored.get(field) != recomputed_entry.get(field):
                mismatches[field] = {
                    "stored": stored.get(field),
                    "recomputed": recomputed_entry.get(field),
                }
        entry_checks.append({
            "key_path": stored.get("key_path"),
            "value_name": stored.get("value_name"),
            "matches": not mismatches,
            "mismatches": mismatches,
        })

    matches = all(check["matches"] for check in entry_checks)
    base.update({
        "replay_status": REPLAY_REPLAYED,
        "recomputed": True,
        "matches_historical": matches,
        "material_path": str(material_path),
        "entry_checks": entry_checks,
        "recomputed_report": recomputed,
        "message": "pinned configuration %s reproduced the stored report"
                   % required["rule_version"],
    })
    return base


# ---------------------------------------------------------------------------
# Comparison / lineage diff
# ---------------------------------------------------------------------------

def _entry_key(entry):
    return (
        str(entry.get("key_path", "") or "").strip().lower(),
        str(entry.get("value_name", "") or "").strip().lower(),
    )


def _material_ref(material):
    return {
        "label": material.get("label"),
        "name": material.get("name"),
        "sha256": material.get("sha256"),
        "size": material.get("size"),
        "hive_internal_name": material.get("hive_internal_name"),
    }


def _rule_ref(rule_config):
    return {
        "pack_id": rule_config.get("pack_id"),
        "rule_version": rule_config.get("rule_version"),
        "title": rule_config.get("title"),
        "config_sha256": rule_config.get("config_sha256"),
    }


def _entry_field_differences(entry_a, entry_b):
    changes = []
    for field in ("status", "reason", "rule_id", "decoder", "interpretation",
                  "decoded_value", "type_code", "type_name", "raw_sha256"):
        if entry_a.get(field) != entry_b.get(field):
            changes.append({
                "field": field,
                "a": entry_a.get(field),
                "b": entry_b.get(field),
            })
    return changes


def _classify_entry(entry_a, entry_b, material_same_file):
    """Classify one matched value change.

    Returns ``(classification, outcome_changed, reasons)``.
    """
    if entry_a is None or entry_b is None:
        return "scope_change", True, ["selector exists on only one side of the comparison"]

    raw_same = entry_a.get("raw_sha256") is not None and (
        entry_a.get("raw_sha256") == entry_b.get("raw_sha256")
    )
    applied_same = applied_rule_signature(entry_a) == applied_rule_signature(entry_b)
    outcome_a = (entry_a.get("status"), canonical_json(entry_a.get("decoded_value")))
    outcome_b = (entry_b.get("status"), canonical_json(entry_b.get("decoded_value")))
    outcome_changed = outcome_a != outcome_b

    reasons = []
    if not raw_same:
        reasons.append("该值的原始字节摘要不同（确切证据发生变化）")
    elif not material_same_file:
        reasons.append("整份原材料身份不同，但该值字节未变（变更位于材料其他位置）")
    if not applied_same:
        reasons.append("该值适用的解码规则/配置不同（解释规则发生变化）")
    elif entry_a.get("rule_id") == entry_b.get("rule_id"):
        reasons.append("该值适用的解码规则相同")

    if not raw_same:
        if not applied_same and outcome_changed:
            return "rule_and_evidence_change", outcome_changed, reasons
        return "evidence_change", outcome_changed, reasons

    if not applied_same:
        if outcome_changed:
            return "rule_change", outcome_changed, reasons
        return "rule_version_only", outcome_changed, reasons

    if outcome_changed:
        return "result_drift", outcome_changed, reasons + [
            "规则与原始字节均相同但派生结果不同，需要排查复现一致性"
        ]
    return "unchanged", False, reasons


def compare_reports(report_a, report_b, role="compliance", generated_at=None):
    """Compare raw identity, viewable derived results and report differences."""
    view_a = view_report(report_a, role)
    view_b = view_report(report_b, role)
    material_a = report_a.get("material", {})
    material_b = report_b.get("material", {})
    rule_a = report_a.get("rule_config", {})
    rule_b = report_b.get("rule_config", {})

    material_same = material_a.get("sha256") == material_b.get("sha256")
    rules_same = rule_a.get("config_sha256") == rule_b.get("config_sha256")

    entries_a = {_entry_key(e): e for e in report_a.get("entries", [])}
    entries_b = {_entry_key(e): e for e in report_b.get("entries", [])}
    view_entries_a = {_entry_key(e): e for e in view_a.get("entries", [])}
    view_entries_b = {_entry_key(e): e for e in view_b.get("entries", [])}

    compared_entries = []
    summary_counter = Counter()
    for key in sorted(set(entries_a) | set(entries_b)):
        entry_a = entries_a.get(key)
        entry_b = entries_b.get(key)
        classification, outcome_changed, reasons = _classify_entry(
            entry_a, entry_b, material_same
        )
        summary_counter[classification] += 1
        compared_entries.append({
            "key_path": (entry_a or entry_b).get("key_path"),
            "value_name": (entry_a or entry_b).get("value_name"),
            "classification": classification,
            "outcome_changed": outcome_changed,
            "reasons": reasons,
            "raw_material": {
                "file_identity_same": material_same,
                "value_raw_sha_a": (entry_a or {}).get("raw_sha256"),
                "value_raw_sha_b": (entry_b or {}).get("raw_sha256"),
                "value_bytes_same": (
                    entry_a is not None and entry_b is not None
                    and entry_a.get("raw_sha256") == entry_b.get("raw_sha256")
                ),
            },
            "rule_config": {
                "pack_version_a": rule_a.get("rule_version"),
                "pack_version_b": rule_b.get("rule_version"),
                "pack_config_same": rules_same,
                "applied_rule_same": (
                    applied_rule_signature(entry_a) == applied_rule_signature(entry_b)
                    if entry_a is not None and entry_b is not None else False
                ),
            },
            "viewable_derived_a": view_entries_a.get(key),
            "viewable_derived_b": view_entries_b.get(key),
            "field_differences": _entry_field_differences(entry_a or {}, entry_b or {}),
        })

    top_level_differences = []
    for field in ("report_schema",):
        if report_a.get(field) != report_b.get(field):
            top_level_differences.append({"field": field, "a": report_a.get(field), "b": report_b.get(field)})
    if rule_a.get("rule_version") != rule_b.get("rule_version"):
        top_level_differences.append({
            "field": "rule_config.rule_version",
            "a": rule_a.get("rule_version"),
            "b": rule_b.get("rule_version"),
        })
    if material_a.get("sha256") != material_b.get("sha256"):
        top_level_differences.append({
            "field": "material.sha256",
            "a": material_a.get("sha256"),
            "b": material_b.get("sha256"),
        })

    if not material_same and not rules_same:
        headline = "原材料与规则配置均不同：条目级分类区分证据变化与规则变化"
    elif not material_same:
        headline = "原材料身份不同（确切证据变化）；规则配置相同"
    elif not rules_same:
        headline = "原材料身份相同（同一份 hive）；规则配置不同（解释规则变化）"
    else:
        headline = "原材料与规则配置均相同"

    return {
        "comparison_schema": SCHEMA_COMPARISON,
        "generated_at": generated_at or now_iso(),
        "view_role": role,
        "headline": headline,
        "raw_materials": {
            "a": _material_ref(material_a),
            "b": _material_ref(material_b),
            "same_identity": material_same,
            "identity_change": "identical" if material_same else "bytes-changed",
        },
        "rule_configs": {
            "a": _rule_ref(rule_a),
            "b": _rule_ref(rule_b),
            "same_config": rules_same,
        },
        "entries": compared_entries,
        "report_differences": top_level_differences,
        "classification_summary": dict(summary_counter),
    }


# Backward-friendly alias for callers that prefer diff_*.
diff_reports = compare_reports


def render_comparison_markdown(comparison, title="报告差异对照"):
    lines = ["# %s" % title, ""]
    lines.append("- 结论：%s" % comparison.get("headline"))
    lines.append("- 可见字段角色：`%s`" % comparison.get("view_role"))
    lines.append("")
    raw = comparison["raw_materials"]
    lines.append("## 1. 原始材料身份")
    lines.append("")
    lines.append("| 侧 | 材料名 | SHA-256 | 大小 |")
    lines.append("| --- | --- | --- | --- |")
    for side in ("a", "b"):
        material = raw[side]
        lines.append(
            "| %s | `%s` | `%s` | %s |"
            % (side.upper(), material.get("name"), material.get("sha256"), material.get("size"))
        )
    lines.append("")
    lines.append("原材料身份相同：**%s**（%s）" % (
        "是" if raw["same_identity"] else "否", raw["identity_change"]))
    lines.append("")

    rules = comparison["rule_configs"]
    lines.append("## 2. 解码规则配置")
    lines.append("")
    lines.append("| 侧 | 包 | 规则版本 | 配置 SHA-256 |")
    lines.append("| --- | --- | --- | --- |")
    for side in ("a", "b"):
        rule = rules[side]
        lines.append(
            "| %s | `%s` | `%s` | `%s` |"
            % (side.upper(), rule.get("pack_id"), rule.get("rule_version"), rule.get("config_sha256"))
        )
    lines.append("")
    lines.append("整包配置相同：**%s**" % ("是" if rules["same_config"] else "否"))
    lines.append("")

    lines.append("## 3. 允许查看的派生结果与条目分类")
    lines.append("")
    lines.append("| 键路径 / 值名 | A 状态 → B 状态 | A 可见派生值 | B 可见派生值 | 分类 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for entry in comparison["entries"]:
        view_a = entry.get("viewable_derived_a") or {}
        view_b = entry.get("viewable_derived_b") or {}

        def _display(value):
            if value is None:
                return "—"
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
            return text if len(text) <= 48 else text[:45] + "..."

        lines.append(
            "| `%s\\%s` | %s → %s | `%s` | `%s` | `%s` |"
            % (
                entry.get("key_path"), entry.get("value_name"),
                view_a.get("status"), view_b.get("status"),
                _display(view_a.get("decoded_value")),
                _display(view_b.get("decoded_value")),
                entry.get("classification"),
            )
        )
    lines.append("")
    for entry in comparison["entries"]:
        lines.append("- `%s\\%s` → **%s**：%s" % (
            entry.get("key_path"), entry.get("value_name"),
            entry.get("classification"), "；".join(entry.get("reasons", []))))
    lines.append("")
    lines.append("分类汇总：`%s`" % json.dumps(
        comparison.get("classification_summary", {}), ensure_ascii=False, sort_keys=True))
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Scenario materials and end-to-end acceptance scenario
# ---------------------------------------------------------------------------

def build_case_materials(case_dir=None, seed_hive=None, force=False):
    root = default_repo_root()
    case_dir = Path(case_dir) if case_dir is not None else root / DEFAULT_CASE_DIRNAME
    materials_dir = case_dir / "materials"
    materials_dir.mkdir(parents=True, exist_ok=True)

    seed_path = Path(seed_hive) if seed_hive is not None else root / SEED_HIVE_REL
    source_bytes = seed_path.read_bytes()
    if md5_hex(source_bytes) != SEED_HIVE_MD5:
        raise RuntimeError(
            "seed fixture %s md5 %s does not match expected %s"
            % (seed_path, md5_hex(source_bytes), SEED_HIVE_MD5)
        )

    case_a = materials_dir / CASE_A_NAME
    if force or not case_a.exists() or sha256_file(case_a) != sha256_hex(source_bytes):
        case_a.write_bytes(source_bytes)

    old_blob = CASE_A_TIMEZONE_TEXT.encode("utf-16-le") + b"\x00\x00"
    new_blob = CASE_B_TIMEZONE_TEXT.encode("utf-16-le") + b"\x00\x00"
    occurrences = source_bytes.count(old_blob)
    if occurrences != 1:
        raise RuntimeError("expected exactly one timezone blob in seed hive, found %d" % occurrences)
    patched = source_bytes.replace(old_blob, new_blob, 1)

    case_b = materials_dir / CASE_B_NAME
    if force or not case_b.exists() or sha256_file(case_b) != sha256_hex(patched):
        case_b.write_bytes(patched)

    return {
        "case_dir": case_dir,
        "materials_dir": materials_dir,
        "case_a": case_a,
        "case_b": case_b,
        "case_a_sha256": sha256_hex(source_bytes),
        "case_b_sha256": sha256_hex(patched),
    }


def build_archived_v0_pack():
    """The withdrawn v0 configuration pinned by the archived historical report.

    This pack is intentionally NOT present in the local ``review_rules``
    registry; it only survives as the pinned configuration inside the
    archived report.
    """
    return {
        "schema": SCHEMA_PACK,
        "pack_id": SCENARIO_PACK_ID,
        "rule_version": ARCHIVED_V0_VERSION,
        "title": "2024 年归档旧版解释规则（本地登记已停用）",
        "status": "withdrawn-not-registered",
        "registered_at": "2024-11-01T09:00:00+08:00",
        "decoding_policy": {
            "match": "selector-allowlist",
            "on_unmatched_value": "unrecognized_type",
        },
        "rules": [
            {
                "rule_id": "v0-standard-name-utf16",
                "selector": {"key_path": "TimeZoneInformation", "value_name": "StandardName"},
                "expected_type_code": 1,
                "decoder": {"kind": "utf16le_text",
                            "options": {"encoding": "utf-16-le", "strip_trailing_nul": True}},
                "interpretation": {"semantic_type": "windows-time-zone-display-name"},
            }
        ],
        "field_rules": DEFAULT_FIELD_POLICIES,
    }


def build_archived_report(case_a_path, targets=None, *, source_path=None,
                          generated_at=ARCHIVED_CLOCK):
    """Construct the pre-update historical report that pins missing v0 rules."""
    target_list = [Target.coerce(t) for t in (targets or SCENARIO_TARGETS)]
    archived_pack = build_archived_v0_pack()
    report = review_material(
        case_a_path,
        archived_pack,
        target_list,
        label="case-a-archived",
        source_path=source_path,
        generated_at=generated_at,
    )
    # The archived report pins a configuration that the current local registry
    # no longer carries; keep the snapshot for evidence but mark availability.
    report["rule_config"]["status"] = "withdrawn-not-registered"
    report["rule_config"]["pack"]["status"] = "withdrawn-not-registered"
    report["rule_config"]["availability"] = "not-registered-locally"
    report["archive_note"] = (
        "This 2024 report was produced with %s. The pack is absent from the "
        "current local rule registry; replay must report rules-missing and "
        "must not substitute the current v2 interpretation." % ARCHIVED_V0_VERSION
    )
    report["report_id"] = content_report_id(
        report["material"], report["rule_config"], target_list
    )
    return report


def _entry_by_name(report, value_name):
    for entry in report.get("entries", []):
        if entry.get("value_name") == value_name:
            return entry
    return None


def run_scenario(repo_root=None, *, write=True):
    """Run the full acceptance scenario and (optionally) persist artifacts."""
    root = Path(repo_root) if repo_root is not None else default_repo_root()
    rules_dir = root / DEFAULT_RULES_DIRNAME
    case_dir = root / DEFAULT_CASE_DIRNAME

    materials = build_case_materials(case_dir)
    registry = load_rule_registry(rules_dir=rules_dir, repo_root=root)
    pack_v1 = registry.get(pack_id=SCENARIO_PACK_ID, rule_version=SCENARIO_V1_VERSION)
    pack_v2 = registry.get(pack_id=SCENARIO_PACK_ID, rule_version=SCENARIO_V2_VERSION)
    if pack_v1 is None or pack_v2 is None:
        raise RuntimeError(
            "the two registered packs %s and %s must exist under %s"
            % (SCENARIO_V1_VERSION, SCENARIO_V2_VERSION, rules_dir)
        )

    targets = [Target(*pair) for pair in SCENARIO_TARGETS]
    rel_a = "%s/materials/%s" % (DEFAULT_CASE_DIRNAME, CASE_A_NAME)
    rel_b = "%s/materials/%s" % (DEFAULT_CASE_DIRNAME, CASE_B_NAME)

    report_a_v1 = review_material(
        materials["case_a"], pack_v1, targets,
        label="case-a", source_path=rel_a, generated_at=SCENARIO_CLOCK,
    )
    report_a_v2 = review_material(
        materials["case_a"], pack_v2, targets,
        label="case-a", source_path=rel_a, generated_at=SCENARIO_CLOCK,
    )
    report_b_v2 = review_material(
        materials["case_b"], pack_v2, targets,
        label="case-b", source_path=rel_b, generated_at=SCENARIO_CLOCK,
    )
    report_archived_v0 = build_archived_report(
        materials["case_a"], targets, source_path=rel_a,
    )

    cmp_rule_change = compare_reports(
        report_a_v1, report_a_v2, generated_at=SCENARIO_CLOCK)
    cmp_evidence_change = compare_reports(
        report_a_v2, report_b_v2, generated_at=SCENARIO_CLOCK)
    cmp_both = compare_reports(
        report_a_v1, report_b_v2, generated_at=SCENARIO_CLOCK)

    replay_v1 = replay_report(report_a_v1, rules_dir=rules_dir, repo_root=root)
    replay_archived = replay_report(report_archived_v0, rules_dir=rules_dir, repo_root=root)

    compliance_v2 = view_report(report_a_v2, "compliance")
    forensic_v2 = view_report(report_a_v2, "forensic")
    compliance_blob = canonical_json(compliance_v2)
    forensic_tz = _entry_by_name(forensic_v2, "TimeZoneKeyName")

    old_api_a = RegistryReader(str(materials["case_a"])).root().value("TimeZoneKeyName")
    old_api_b = RegistryReader(str(materials["case_b"])).root().value("TimeZoneKeyName")

    tz_v1 = _entry_by_name(report_a_v1, "TimeZoneKeyName")
    tz_v2 = _entry_by_name(report_a_v2, "TimeZoneKeyName")
    tz_b2 = _entry_by_name(report_b_v2, "TimeZoneKeyName")
    std_rule_pair = next(
        entry for entry in cmp_rule_change["entries"]
        if entry["value_name"] == "StandardName"
    )
    tz_rule_pair = next(
        entry for entry in cmp_rule_change["entries"]
        if entry["value_name"] == "TimeZoneKeyName"
    )
    tz_evidence_pair = next(
        entry for entry in cmp_evidence_change["entries"]
        if entry["value_name"] == "TimeZoneKeyName"
    )

    acceptance = {
        "two_registered_configs": len(registry.packs) == 2,
        "registered_versions": registry.versions(),
        "same_value_case_a": {
            "v1_status": tz_v1["status"],
            "v1_decoded_value": tz_v1["decoded_value"],
            "v1_reason": tz_v1["reason"],
            "v2_status": tz_v2["status"],
            "v2_decoded_value": tz_v2["decoded_value"],
            "v2_rule_id": tz_v2["rule_id"],
            "observed_type_name": tz_v2["type_name"],
            "observed_type_code": tz_v2["type_code"],
        },
        "second_material_case_b": {
            "material_a_sha256": materials["case_a_sha256"],
            "material_b_sha256": materials["case_b_sha256"],
            "materials_distinct": materials["case_a_sha256"] != materials["case_b_sha256"],
            "same_size": materials["case_a"].stat().st_size == materials["case_b"].stat().st_size,
            "v2_decoded_value_b": tz_b2["decoded_value"],
        },
        "diff_classification": {
            "rule_change_timezone_entry": tz_rule_pair["classification"],
            "evidence_change_timezone_entry": tz_evidence_pair["classification"],
            "standard_name_in_rule_pair": std_rule_pair["classification"],
            "rule_pair_summary": cmp_rule_change["classification_summary"],
            "evidence_pair_summary": cmp_evidence_change["classification_summary"],
        },
        "replay_boundaries": {
            "legacy_v1_replay_status": replay_v1["replay_status"],
            "legacy_v1_matches_historical": replay_v1["matches_historical"],
            "legacy_v1_timezone_still_unrecognized": _entry_by_name(
                replay_v1["recomputed_report"], "TimeZoneKeyName"
            )["status"] if replay_v1.get("recomputed_report") else None,
            "archived_v0_replay_status": replay_archived["replay_status"],
            "archived_v0_recomputed": replay_archived["recomputed"],
            "archived_v0_stored_timezone_status": _entry_by_name(
                report_archived_v0, "TimeZoneKeyName"
            )["status"],
            "archived_v0_available_versions": replay_archived["available_rule_versions"],
        },
        "field_visibility": {
            "compliance_hides_raw_bytes": "raw_bytes_b64" not in compliance_blob,
            "compliance_hides_source_path": "source_path" not in compliance_blob,
            "forensic_keeps_raw_bytes": bool(forensic_tz and forensic_tz.get("raw_bytes_b64")),
            "forensic_raw_matches_old_api": bool(
                forensic_tz and forensic_tz.get("raw_bytes_b64") == b64_bytes(old_api_a.raw_data())
            ),
            "compliance_shows_decoded": _entry_by_name(
                compliance_v2, "TimeZoneKeyName"
            ).get("decoded_value") == CASE_A_TIMEZONE_TEXT,
        },
        "legacy_data_api": {
            "case_a_timezone_value": old_api_a.value(),
            "case_a_timezone_type": old_api_a.value_type_str(),
            "case_a_raw_sha256": sha256_hex(old_api_a.raw_data()),
            "case_b_timezone_value": old_api_b.value(),
            "case_b_timezone_type": old_api_b.value_type_str(),
        },
    }

    result = {
        "scenario_schema": "python-registry.review-scenario-result/v1",
        "generated_at": SCENARIO_CLOCK,
        "repo_root": str(root),
        "acceptance": acceptance,
        "reports": {},
        "comparisons": {
            "rule_change_a_v1_vs_a_v2": cmp_rule_change,
            "evidence_change_a_v2_vs_b_v2": cmp_evidence_change,
            "rule_and_evidence_a_v1_vs_b_v2": cmp_both,
        },
        "replay_receipts": {
            "report_a_v1": _replay_receipt(replay_v1),
            "report_archived_v0": _replay_receipt(replay_archived),
        },
    }

    if write:
        reports_dir = case_dir / "reports"
        comparison_dir = case_dir / "comparison"
        report_paths = {
            "report_a_v1_legacy": write_report(
                report_a_v1, reports_dir / "report-a-v1-legacy.json"),
            "report_a_v2_current": write_report(
                report_a_v2, reports_dir / "report-a-v2-current.json"),
            "report_b_v2_current": write_report(
                report_b_v2, reports_dir / "report-b-v2-current.json"),
            "report_archived_v0_missing": write_report(
                report_archived_v0, reports_dir / "report-archived-v0-missing.json"),
        }
        result["reports"] = {
            key: (str(path.relative_to(root)) if path.is_relative_to(root) else str(path))
            for key, path in report_paths.items()
        }

        lineage_diff = {
            "schema": "python-registry.lineage-diff-bundle/v1",
            "generated_at": SCENARIO_CLOCK,
            "pairs": result["comparisons"],
            "replay_boundaries": result["replay_receipts"],
            "acceptance": acceptance,
        }
        write_json(comparison_dir / "lineage-diff.json", lineage_diff)
        write_json(case_dir / "scenario-result.json", result)

        markdown_parts = [
            render_comparison_markdown(
                cmp_rule_change,
                title="对照一：同一材料 A，旧规则 v1 → 当前规则 v2（规则变化）",
            ),
            render_comparison_markdown(
                cmp_evidence_change,
                title="对照二：同一规则 v2，材料 A → 内容变更的材料 B（确切证据变化）",
            ),
            "## 4. 旧规则复查与缺失规则边界",
            "",
            "- `report-a-v1-legacy.json` 用登记的 v1 包回放：状态 `%s`，与历史报告一致：`%s`；"
            "TimeZoneKeyName 在旧规则下仍为 `%s`。"
            % (replay_v1["replay_status"], replay_v1["matches_historical"],
               acceptance["replay_boundaries"]["legacy_v1_timezone_still_unrecognized"]),
            "- `report-archived-v0-missing.json` 钉住本地未登记的 %s：回放状态 `%s`，"
            "未用 v2 重新解释（recomputed=%s），历史记录仍可读。"
            % (ARCHIVED_V0_VERSION, replay_archived["replay_status"],
               replay_archived["recomputed"]),
            "",
            "## 5. 验收事实",
            "",
            "```json",
            json.dumps(acceptance, ensure_ascii=False, indent=2, sort_keys=True),
            "```",
            "",
        ]
        (comparison_dir / "lineage-diff.md").write_text(
            "\n".join(markdown_parts), encoding="utf-8"
        )

    return result


def _replay_receipt(replay):
    return {
        "report_id": replay.get("report_id"),
        "replay_status": replay.get("replay_status"),
        "recomputed": replay.get("recomputed"),
        "matches_historical": replay.get("matches_historical"),
        "required_rule_config": replay.get("required_rule_config"),
        "available_rule_versions": replay.get("available_rule_versions"),
        "message": replay.get("message"),
        "entry_checks": replay.get("entry_checks"),
    }


# ---------------------------------------------------------------------------
# Command line entry point
# ---------------------------------------------------------------------------

def _resolve_pack_argument(pack_argument, rules_dir, repo_root):
    candidate = Path(pack_argument)
    if candidate.is_file():
        return load_rule_pack(candidate)
    registry = load_rule_registry(rules_dir=rules_dir, repo_root=repo_root)
    pack = registry.get(rule_version=pack_argument) or registry.get(pack_id=pack_argument)
    if pack is None:
        raise SystemExit("cannot resolve registered pack %r under %s"
                         % (pack_argument, resolve_rules_dir(rules_dir, repo_root)))
    return pack


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="python -m Registry.ReviewLineage",
        description="python-registry 版本化审阅入口：解码配置、可见字段规则与原材料身份的保留/复查/对照。",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("list-packs", help="列出本地已登记的解码配置")

    review_parser = subparsers.add_parser("review", help="用指定配置对一份材料生成版本化报告")
    review_parser.add_argument("--material", required=True, help="hive 路径")
    review_parser.add_argument("--pack", required=True,
                               help="规则包 JSON 路径，或已登记的 rule_version/pack_id")
    review_parser.add_argument("--rules-dir", default=None)
    review_parser.add_argument("--repo-root", default=None)
    review_parser.add_argument("--label", default=None)
    review_parser.add_argument("--target", action="append", default=None,
                               help="形如 'KeyPath=ValueName'，可重复；默认场景目标")
    review_parser.add_argument("--out", default=None, help="报告 JSON 输出路径")
    review_parser.add_argument("--generated-at", default=None)

    replay_parser = subparsers.add_parser("replay", help="按报告钉住的规则版本复查历史报告")
    replay_parser.add_argument("--report", required=True)
    replay_parser.add_argument("--rules-dir", default=None)
    replay_parser.add_argument("--repo-root", default=None)
    replay_parser.add_argument("--material-root", default=None)
    replay_parser.add_argument("--out", default=None)

    diff_parser = subparsers.add_parser("diff", help="对照两份报告并区分规则变化/证据变化")
    diff_parser.add_argument("--a", required=True)
    diff_parser.add_argument("--b", required=True)
    diff_parser.add_argument("--role", default="compliance")
    diff_parser.add_argument("--out", default=None)
    diff_parser.add_argument("--md", default=None)

    demo_parser = subparsers.add_parser("demo",
                                        help="运行完整验收场景并写入 review_case/ 产物")
    demo_parser.add_argument("--repo-root", default=None)
    demo_parser.add_argument("--no-write", action="store_true")

    return parser


def main(argv=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "list-packs":
        registry = load_rule_registry()
        for pack in registry.packs:
            print("%s  %s  sha256=%s  rules=%d" % (
                pack.get("pack_id"), pack.get("rule_version"),
                config_sha256(pack)[:16], len(pack.get("rules", []))))
        return 0

    if args.command == "review":
        repo_root = Path(args.repo_root) if args.repo_root else default_repo_root()
        pack = _resolve_pack_argument(args.pack, args.rules_dir, repo_root)
        targets = [Target.coerce(item) for item in args.target] if args.target else [
            Target(*pair) for pair in SCENARIO_TARGETS
        ]
        report = review_material(
            args.material, pack, targets, label=args.label,
            source_path=args.material if os.path.isabs(args.material) is False else None,
            generated_at=args.generated_at,
        )
        if args.out:
            write_report(report, args.out)
            print("wrote %s (report_id=%s)" % (args.out, report["report_id"]))
        print(json.dumps([
            {"value": e["value_name"], "status": e["status"],
             "type": e["type_name"], "decoded": e.get("decoded_value"),
             "rule": e.get("rule_id")}
            for e in report["entries"]
        ], ensure_ascii=False, indent=2))
        return 0

    if args.command == "replay":
        report = read_report(args.report)
        replay_root = Path(args.repo_root) if args.repo_root else default_repo_root()
        result = replay_report(
            report,
            rules_dir=args.rules_dir,
            repo_root=replay_root,
            material_root=Path(args.material_root) if args.material_root else None,
        )
        if args.out:
            write_json(args.out, _replay_receipt(result))
            print("wrote %s" % args.out)
        print(json.dumps(_replay_receipt(result), ensure_ascii=False, indent=2))
        return 0 if result["replay_status"] == REPLAY_REPLAYED else 2

    if args.command == "diff":
        report_a = read_report(args.a)
        report_b = read_report(args.b)
        comparison = compare_reports(report_a, report_b, role=args.role)
        if args.out:
            write_json(args.out, comparison)
            print("wrote %s" % args.out)
        if args.md:
            Path(args.md).write_text(render_comparison_markdown(comparison), encoding="utf-8")
            print("wrote %s" % args.md)
        print(json.dumps(comparison["classification_summary"], ensure_ascii=False))
        for entry in comparison["entries"]:
            print("%s\\%s: %s" % (entry["key_path"], entry["value_name"],
                                  entry["classification"]))
        return 0

    if args.command == "demo":
        result = run_scenario(
            repo_root=Path(args.repo_root) if args.repo_root else None,
            write=not args.no_write,
        )
        print(json.dumps(result["acceptance"], ensure_ascii=False, indent=2, sort_keys=True))
        if result.get("reports"):
            print("reports:")
            for key, path in result["reports"].items():
                print("  %s -> %s" % (key, path))
        return 0

    parser.error("unknown command")
    return 1


if __name__ == "__main__":
    sys.exit(main())
