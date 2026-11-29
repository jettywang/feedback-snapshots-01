# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  layout_audit.py

<Author>
  in-toto contributors

<Started>
  Nov 30, 2026

<Copyright>
  See LICENSE for licensing information.

<Purpose>
  Provide a single, non-destructive boundary for checking a layout after it
  has been edited and before it is signed.

  Layout editing helpers (e.g. ``Layout.remove_step_by_name`` and
  ``Layout.remove_functionary_key``) only change the collection they are called
  on. They cannot know whether another step, inspection or artifact rule still
  refers to the removed object. This module inspects those cross-references on
  demand and reports every finding with a stable JSON-path-like location.

  The functions deliberately do not run as part of ``Layout.validate`` or
  metadata loading. Existing (old) layouts therefore remain readable, and
  callers opt in to the stricter pre-sign contract explicitly.

<Classes>
  LayoutIssue:
      one located error or warning

  LayoutAudit:
      all findings for one layout

  LayoutChange:
      one difference between an approved and a proposed layout

  LayoutPreview:
      before/after snapshots plus changes and audit results

<Functions>
  audit_layout:
      check cross-references and locally satisfiable contracts

  diff_layouts:
      list the contract changes between two layouts

  build_layout_previews:
      build the before/after preview used by the command line tool

  format_audit, format_changes:
      render findings and changes for humans
"""

from dataclasses import asdict, dataclass, field
from typing import Optional

import attr
import securesystemslib.exceptions

import in_toto.rulelib
from in_toto.models.layout import Layout

RULE_TYPES = ("expected_materials", "expected_products")


@dataclass(frozen=True)
class LayoutIssue:
    """A single located layout audit finding.

    Attributes:
      code: A stable machine-readable identifier, e.g.
          ``unknown-rule-target``.
      location: A JSON-path-like location, e.g.
          ``steps[1].expected_materials[0][5]``.
      message: A human readable explanation.
      severity: Either ``error`` (blocks signing) or ``warning`` (advisory).
    """

    code: str
    location: str
    message: str
    severity: str = "error"

    def to_dict(self):
        """Return the JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass
class LayoutAudit:
    """All audit findings for one layout."""

    issues: list[LayoutIssue] = field(default_factory=list)

    @property
    def errors(self):
        """Return findings that block signing."""
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self):
        """Return advisory findings."""
        return [i for i in self.issues if i.severity == "warning"]

    @property
    def ok(self):
        """Return True if no finding blocks signing."""
        return not self.errors

    def to_dict(self):
        """Return the JSON-serializable dictionary representation."""
        return {
            "ok": self.ok,
            "errors": [i.to_dict() for i in self.errors],
            "warnings": [i.to_dict() for i in self.warnings],
        }


@dataclass(frozen=True)
class LayoutChange:
    """A single contract change between two layouts."""

    kind: str
    location: str
    message: str

    def to_dict(self):
        """Return the JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass
class LayoutPreview:
    """Before/after layout snapshots with changes and audits."""

    before: Optional[dict]
    after: dict
    before_audit: Optional[LayoutAudit]
    after_audit: LayoutAudit
    changes: list[LayoutChange] = field(default_factory=list)

    @property
    def ok(self):
        """Return True if the proposed layout may be signed."""
        return self.after_audit.ok

    def to_dict(self):
        """Return the JSON-serializable dictionary representation."""
        return {
            "ok": self.ok,
            "before": (
                None
                if self.before is None
                else {
                    "layout": self.before,
                    "audit": self.before_audit.to_dict(),
                }
            ),
            "after": {
                "layout": self.after,
                "audit": self.after_audit.to_dict(),
            },
            "changes": [c.to_dict() for c in self.changes],
        }


def _layout_to_dict(layout):
    """Return a plain dictionary representation of a Layout object."""
    return attr.asdict(layout)


def _rule_location(context, field_name, rule_index, rule):
    """Build a precise location for a rule's FROM target.

    All MATCH rule variants end with the destination name, so the last
    element index is also the index of the cross-reference that matters here.
    """
    return (
        f"{context.list_name}[{context.index}].{field_name}"
        f"[{rule_index}][{len(rule) - 1}]"
    )


def _is_deferred(value):
    """Return True if value still contains a parameter substitution marker."""
    return isinstance(value, str) and "{" in value and "}" in value


@dataclass(frozen=True)
class _ItemContext:
    """Location of one step or inspection and the names it may reference."""

    list_name: str
    index: int
    name: str
    known_names: frozenset
    inspection_names: frozenset

    @property
    def location(self):
        """Return the item's base location."""
        return f"{self.list_name}[{self.index}]"


def _audit_rule(audit, context, field_name, rule_index, rule):
    """Check the cross-references of one artifact rule."""
    base_location = f"{context.location}.{field_name}[{rule_index}]"

    try:
        rule_data = in_toto.rulelib.unpack_rule(rule)
    except securesystemslib.exceptions.FormatError as e:
        audit.issues.append(
            LayoutIssue(
                code="malformed-rule",
                location=base_location,
                message=(
                    f"{context.name} has a malformed {field_name} rule: {e}"
                ),
            )
        )
        return

    if rule_data is None or rule_data["rule_type"] != "match":
        return

    dest_name = rule_data["dest_name"]
    location = _rule_location(context, field_name, rule_index, rule)

    if _is_deferred(dest_name):
        audit.issues.append(
            LayoutIssue(
                code="deferred-rule-target",
                location=location,
                message=(
                    f"{context.name} {field_name} rule {rule_index} references"
                    f" '{dest_name}', which is a parameter placeholder. It is"
                    " only resolved at verification time; make sure a"
                    " substitution value is supplied."
                ),
                severity="warning",
            )
        )
        return

    if dest_name not in context.known_names:
        audit.issues.append(
            LayoutIssue(
                code="unknown-rule-target",
                location=location,
                message=(
                    f"{context.name} {field_name} rule {rule_index} references"
                    f" unknown step or inspection '{dest_name}'."
                ),
            )
        )
        return

    # Step rules are processed before inspection commands run, so a step rule
    # that names an inspection can never find its destination link.
    if context.list_name == "steps" and dest_name in context.inspection_names:
        audit.issues.append(
            LayoutIssue(
                code="step-rule-targets-inspection",
                location=location,
                message=(
                    f"Step '{context.name}' {field_name} rule {rule_index}"
                    f" references inspection '{dest_name}'. Step rules are"
                    " verified before inspections run, so this reference"
                    " cannot be fulfilled."
                ),
            )
        )


def _audit_item(audit, context, item, keyids):
    """Check cross-references and contract consistency of one item."""
    for field_name in RULE_TYPES:
        rules = getattr(item, field_name, [])
        if not isinstance(rules, list):
            continue

        for rule_index, rule in enumerate(rules):
            _audit_rule(audit, context, field_name, rule_index, rule)

    if context.list_name != "steps":
        return

    pubkeys = getattr(item, "pubkeys", [])
    if not isinstance(pubkeys, list):
        return

    for key_index, keyid in enumerate(pubkeys):
        if keyid not in keyids:
            audit.issues.append(
                LayoutIssue(
                    code="unknown-functionary-key",
                    location=f"{context.location}.pubkeys[{key_index}]",
                    message=(
                        f"Step '{context.name}' authorizes keyid '{keyid}',"
                        " but that key is not in the layout's key store."
                    ),
                )
            )

    threshold = getattr(item, "threshold", 0)
    if isinstance(threshold, int) and threshold > len(set(pubkeys)):
        audit.issues.append(
            LayoutIssue(
                code="unreachable-threshold",
                location=f"{context.location}.threshold",
                message=(
                    f"Step '{context.name}' requires {threshold} distinct"
                    f" functionar{'y' if threshold == 1 else 'ies'}, but"
                    f" only {len(set(pubkeys))} keyid(s) are authorized."
                ),
            )
        )


def audit_layout(layout):
    """Check a layout's cross-references and locally satisfiable contracts.

    The check does not mutate the layout and does not reject old layouts. It
    reports:

    * step pubkeys missing from the layout key store,
    * MATCH rules whose destination step or inspection does not exist,
    * step rules that target an inspection (verified too early to resolve),
    * malformed rules and unreachable thresholds,
    * unused functionary keys and deferred parameter references as warnings.

    Arguments:
      layout: A Layout object.

    Raises:
      securesystemslib.exceptions.FormatError: Argument is not a Layout.

    Returns:
      A LayoutAudit object with located issues.
    """
    if not isinstance(layout, Layout):
        raise securesystemslib.exceptions.FormatError(
            "Argument 'layout' must be a Layout object!"
        )

    audit = LayoutAudit()

    steps = layout.steps if isinstance(layout.steps, list) else []
    inspections = layout.inspect if isinstance(layout.inspect, list) else []

    step_names = {step.name for step in steps}
    inspection_names = {inspection.name for inspection in inspections}
    known_names = step_names | inspection_names

    keyids = set(layout.keys) if isinstance(layout.keys, dict) else set()
    # GPG layouts may authorize a subkey keyid while storing its main key.
    subkey_keyids = set()
    if isinstance(layout.keys, dict):
        for key in layout.keys.values():
            subkey_keyids.update(key.get("subkeys", {}).keys())
    keyids |= subkey_keyids

    # Referenced keys are computed while walking steps, so unused keys can be
    # reported in a second pass.
    referenced_keyids = set()

    for list_name, items in [("steps", steps), ("inspect", inspections)]:
        for index, item in enumerate(items):
            context = _ItemContext(
                list_name,
                index,
                item.name,
                frozenset(known_names),
                frozenset(inspection_names),
            )
            if list_name == "steps":
                for keyid in getattr(item, "pubkeys", []) or []:
                    referenced_keyids.add(keyid)
            _audit_item(audit, context, item, keyids)

    for keyid in layout.keys or {}:
        if keyid not in referenced_keyids:
            audit.issues.append(
                LayoutIssue(
                    code="unused-functionary-key",
                    location=f"keys['{keyid}']",
                    message=(
                        f"Functionary key '{keyid}' is present in the layout"
                        " but no step authorizes it."
                    ),
                    severity="warning",
                )
            )

    return audit


def _diff_rule_list(changes, location_prefix, item, other_item, field_name):
    """Append rule list differences to changes."""
    rules = getattr(item, field_name, []) or []
    other_rules = getattr(other_item, field_name, []) or []
    max_len = max(len(rules), len(other_rules))

    for rule_index in range(max_len):
        location = f"{location_prefix}.{field_name}[{rule_index}]"
        rule = rules[rule_index] if rule_index < len(rules) else None
        other_rule = (
            other_rules[rule_index] if rule_index < len(other_rules) else None
        )

        if rule == other_rule:
            continue

        if rule is None:
            changes.append(
                LayoutChange(
                    "rule-added",
                    location,
                    f"Rule added to '{getattr(other_item, 'name', '')}':"
                    f" {' '.join(other_rule)}",
                )
            )
        elif other_rule is None:
            changes.append(
                LayoutChange(
                    "rule-removed",
                    location,
                    f"Rule removed from '{getattr(item, 'name', '')}':"
                    f" {' '.join(rule)}",
                )
            )
        else:
            changes.append(
                LayoutChange(
                    "rule-changed",
                    location,
                    "Rule changed from '{}' to '{}'".format(
                        " ".join(rule), " ".join(other_rule)
                    ),
                )
            )


def _diff_item(changes, list_name, index, item, other_item):
    """Append field differences of one step or inspection to changes."""
    name = getattr(item, "name", "")
    other_name = getattr(other_item, "name", "")
    prefix = f"{list_name}[{index}]"

    if name != other_name:
        changes.append(
            LayoutChange(
                "item-renamed",
                prefix,
                f"Item renamed from '{name}' to '{other_name}'.",
            )
        )

    fields = ["expected_materials", "expected_products"]
    if list_name == "steps":
        fields.extend(["pubkeys", "threshold", "expected_command"])

    for field_name in fields:
        value = getattr(item, field_name, None)
        other_value = getattr(other_item, field_name, None)
        if value == other_value:
            continue

        if field_name in RULE_TYPES:
            _diff_rule_list(changes, prefix, item, other_item, field_name)
        else:
            changes.append(
                LayoutChange(
                    f"{field_name}-changed",
                    f"{prefix}.{field_name}",
                    f"'{other_name}' {field_name} changed from"
                    f" {value!r} to {other_value!r}.",
                )
            )


def _ordered_names(items):
    """Return item names in layout order."""
    return [getattr(item, "name", None) for item in items]


def _diff_functionary_keys(changes, approved_keys, proposed_keys):
    """Append functionary key changes to changes."""
    for keyid in approved_keys:
        if keyid not in proposed_keys:
            changes.append(
                LayoutChange(
                    "functionary-key-removed",
                    f"keys['{keyid}']",
                    f"Removed functionary key '{keyid}'.",
                )
            )

    for keyid in proposed_keys:
        if keyid not in approved_keys:
            changes.append(
                LayoutChange(
                    "functionary-key-added",
                    f"keys['{keyid}']",
                    f"Added functionary key '{keyid}'.",
                )
            )
        elif approved_keys[keyid] != proposed_keys[keyid]:
            changes.append(
                LayoutChange(
                    "functionary-key-changed",
                    f"keys['{keyid}']",
                    f"Functionary key '{keyid}' material changed.",
                )
            )


def _diff_item_lists(changes, list_name, before_items, after_items):
    """Append added, removed, reordered and changed items to changes."""
    singular = "step" if list_name == "steps" else "inspection"
    before_by_name = {item.name: item for item in before_items}
    after_by_name = {item.name: item for item in after_items}

    for index, item in enumerate(before_items):
        if item.name not in after_by_name:
            changes.append(
                LayoutChange(
                    f"{singular}-removed",
                    f"{list_name}[{index}]",
                    f"Removed {singular} '{item.name}'.",
                )
            )

    for index, item in enumerate(after_items):
        if item.name not in before_by_name:
            changes.append(
                LayoutChange(
                    f"{singular}-added",
                    f"{list_name}[{index}]",
                    f"Added {singular} '{item.name}'.",
                )
            )

    before_order = [
        name for name in _ordered_names(before_items) if name in after_by_name
    ]
    after_order = [
        name for name in _ordered_names(after_items) if name in before_by_name
    ]
    if before_order != after_order:
        changes.append(
            LayoutChange(
                f"{list_name}-reordered",
                list_name,
                f"Order changed from {before_order} to {after_order}.",
            )
        )

    for index, item in enumerate(after_items):
        approved_item = before_by_name.get(item.name)
        if approved_item is not None:
            _diff_item(changes, list_name, index, approved_item, item)


def diff_layouts(approved, proposed):
    """Return the contract changes between an approved and a proposed layout.

    Removed steps and inspections are reported at their location in the
    approved layout. Additions and field changes are reported at their location
    in the proposed layout. Matched items are compared by name, not by list
    position, so reordering does not hide per-item changes.

    Arguments:
      approved: The currently approved Layout object.
      proposed: The edited Layout object.

    Raises:
      securesystemslib.exceptions.FormatError: An argument is not a Layout.

    Returns:
      A list of LayoutChange objects.
    """
    for arg in (approved, proposed):
        if not isinstance(arg, Layout):
            raise securesystemslib.exceptions.FormatError(
                "Arguments must be Layout objects!"
            )

    changes = []
    steps = (approved.steps, proposed.steps)
    inspections = (approved.inspect, proposed.inspect)

    for list_name, before_items, after_items in [
        ("steps", *steps),
        ("inspect", *inspections),
    ]:
        _diff_item_lists(
            changes,
            list_name,
            before_items if isinstance(before_items, list) else [],
            after_items if isinstance(after_items, list) else [],
        )

    approved_keys = approved.keys if isinstance(approved.keys, dict) else {}
    proposed_keys = proposed.keys if isinstance(proposed.keys, dict) else {}
    _diff_functionary_keys(changes, approved_keys, proposed_keys)

    if approved.expires != proposed.expires:
        changes.append(
            LayoutChange(
                "expires-changed",
                "expires",
                f"Expiration changed from '{approved.expires}' to"
                f" '{proposed.expires}'.",
            )
        )

    if approved.readme != proposed.readme:
        changes.append(
            LayoutChange(
                "readme-changed",
                "readme",
                "Readme changed.",
            )
        )

    return changes


def build_layout_previews(approved, proposed):
    """Build before/after previews and audit results for a layout edit.

    Arguments:
      approved: The currently approved Layout object, or None for a first
          approval.
      proposed: The edited Layout object.

    Raises:
      securesystemslib.exceptions.FormatError: Proposed (or approved, if not
          None) is not a Layout.

    Returns:
      A LayoutPreview object.
    """
    if not isinstance(proposed, Layout):
        raise securesystemslib.exceptions.FormatError(
            "Argument 'proposed' must be a Layout object!"
        )

    if approved is not None and not isinstance(approved, Layout):
        raise securesystemslib.exceptions.FormatError(
            "Argument 'approved' must be a Layout object or None!"
        )

    before = None if approved is None else _layout_to_dict(approved)
    before_audit = None if approved is None else audit_layout(approved)

    return LayoutPreview(
        before=before,
        after=_layout_to_dict(proposed),
        before_audit=before_audit,
        after_audit=audit_layout(proposed),
        changes=[] if approved is None else diff_layouts(approved, proposed),
    )


def format_audit(audit, heading="Layout audit"):
    """Render a LayoutAudit as human-readable text."""
    lines = [
        f"{heading}: "
        f"{'OK' if audit.ok else 'BLOCKED'}"
        f" ({len(audit.errors)} error(s), {len(audit.warnings)} warning(s))"
    ]

    for label, issues in [
        ("Unresolved references", audit.errors),
        ("Warnings", audit.warnings),
    ]:
        if not issues:
            continue
        lines.append(f"{label}:")
        for issue in issues:
            lines.append(
                f"  - {issue.location}: [{issue.code}] {issue.message}"
            )

    return "\n".join(lines)


def format_changes(changes, heading="Contract changes"):
    """Render LayoutChange objects as human-readable text."""
    lines = [f"{heading}: {len(changes)} change(s)"]
    for change in changes:
        lines.append(f"  - {change.location}: [{change.kind}] {change.message}")
    return "\n".join(lines)


def format_preview(preview):
    """Render a LayoutPreview as human-readable text."""
    lines = [format_changes(preview.changes), ""]

    if preview.before is None:
        lines.append("Before (approved): no approved layout supplied")
    else:
        lines.append(
            "Before (approved): "
            f"{len(preview.before.get('steps', []))} step(s), "
            f"{len(preview.before.get('inspect', []))} inspection(s)"
        )
        lines.append(format_audit(preview.before_audit, "  Approved audit"))

    lines.append(
        "After (proposed): "
        f"{len(preview.after.get('steps', []))} step(s), "
        f"{len(preview.after.get('inspect', []))} inspection(s)"
    )
    lines.append(format_audit(preview.after_audit, "  Proposed audit"))

    if preview.ok:
        lines.append("Proposed layout may be signed.")
    else:
        lines.append(
            "Proposed layout must not be signed; the approved layout is"
            " left untouched."
        )

    return "\n".join(lines)
