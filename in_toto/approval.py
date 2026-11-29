# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  approval.py

<Purpose>
  Records, propagates and asserts the *approval* evidence produced while an
  in-toto layout (in particular a sub-layout) is verified.

  The normal in-toto verification flow either raises on the first failing
  rule or returns a bare summary link. A parent layout that delegates a step
  to a sub-layout therefore learns only that the sub-layout "passed", but not
  *which of its own rules* were actually exercised. Two sub-layouts that emit
  identical materials/products are indistinguishable to the parent, even
  though they may have been checked through different rules (different
  approval paths).

  The data collected here is intentionally limited to externally disclosable
  approval information:

    * the identity of the layout that performed the checks,
    * every step/inspection and every material/product rule that was applied,
    * the result of each individual rule check,
    * the set of rules that completed successfully.

  Nothing about the internal execution environment is added. The record is
  stored in the link's ``byproducts`` dictionary (an already opaque and
  serializable field), so the signed :class:`~in_toto.models.link.Link`
  schema does not have to change. A parent only ever trusts the rule coverage
  it can read back from the child's summary link instead of assuming that a
  successful verification implies a particular set of checks.

"""

import copy

from in_toto.exceptions import ApprovalInsufficientError

# Key under which the approval record is carried in a Link's byproducts dict.
APPROVAL_KEY = "in-toto-approval"

# Result markers stored per rule. Only "pass" is treated as coverage.
RESULT_PASS = "pass"
RESULT_FAIL = "fail"

# The two artifact collections every supply chain item exposes.
SOURCE_TYPES = ("materials", "products")


def new_approval(layout_name=""):
    """Create an empty approval record for a layout verification run.

    Arguments:
      layout_name: A human/operator chosen identifier of the layout whose
          checks are being recorded. It is carried verbatim and is what lets
          two otherwise identical summaries be traced to different approval
          paths.

    Returns:
      A fresh approval record dictionary.
    """
    return {
        "layout": layout_name,
        "items": {},
        "rules_checked": [],
        "rules_passed": [],
    }


def record_rule(approval, item_name, source_type, rule, result):
    """Record the outcome of applying a single artifact rule.

    Arguments:
      approval: The approval record to update (created by
          :func:`new_approval`).
      item_name: Name of the step or inspection the rule belongs to.
      source_type: ``"materials"`` or ``"products"``.
      rule: The rule as declared in the layout (a list, e.g.
          ``["CREATE", "foo.py"]``).
      result: :data:`RESULT_PASS` or :data:`RESULT_FAIL`.

    """
    if source_type not in SOURCE_TYPES:
        raise ValueError(
            "source_type must be one of "
            f"{SOURCE_TYPES}, got: {source_type!r}"
        )
    if result not in (RESULT_PASS, RESULT_FAIL):
        raise ValueError(
            "result must be one of "
            f"({RESULT_PASS!r}, {RESULT_FAIL!r}), got: {result!r}"
        )

    rule_id = _rule_id(item_name, source_type, rule)
    entry = {
        "item": item_name,
        "type": source_type,
        "rule": list(rule),
        "result": result,
    }

    item_entry = approval["items"].setdefault(
        item_name, {"materials": [], "products": []}
    )
    item_entry[source_type].append(entry)
    approval["rules_checked"].append(rule_id)

    if result == RESULT_PASS:
        approval["rules_passed"].append(rule_id)


def _rule_id(item_name, source_type, rule):
    """Stable string identifier for a rule, used for coverage comparison."""
    return f"{item_name}:{source_type}:{' '.join(rule)}"


def attach_approval(link, approval):
    """Attach a deep copy of the approval record to a link's byproducts.

    The link keeps its normal materials/products, so an existing consumer that
    ignores :data:`APPROVAL_KEY` is unaffected, while an aware parent can read
    the coverage back.
    """
    link.byproducts = dict(link.byproducts)
    link.byproducts[APPROVAL_KEY] = copy.deepcopy(approval)


def get_approval(link):
    """Return the approval record carried by a link, or ``None``.

    A plain link produced without verification (e.g. a functionary's step
    link) has no approval record and therefore provides no coverage.
    """
    if not isinstance(getattr(link, "byproducts", None), dict):
        return None
    return link.byproducts.get(APPROVAL_KEY)


def passed_rules(link):
    """Return the set of rule ids a link's approval says were checked and
    passed. Empty for links without an approval record."""
    approval = get_approval(link)
    if not approval:
        return set()
    return set(approval.get("rules_passed", []))


def assert_parent_coverage(summary_link, required_rules):
    """Assert that a (sub-layout) summary link covers the parent's rules.

    This is the acceptance check a parent layout performs after a delegated
    sub-layout verification returns. It trusts only the rule coverage actually
    recorded in the child's summary link; a child that verified successfully
    but never ran a required rule fails here.

    Arguments:
      summary_link: The link returned by verifying the sub-layout.
      required_rules: An iterable of rule ids (as produced by
          :func:`rule_id`) that the parent depends on the child having passed.

    Raises:
      ApprovalInsufficientError: If any required rule id is missing from the
          child's passed-rule coverage.

    """
    covered = passed_rules(summary_link)
    missing = sorted(set(required_rules) - covered)
    if missing:
        approval = get_approval(summary_link)
        layout = approval.get("layout") if approval else None
        raise ApprovalInsufficientError(
            "Parent requires approval evidence that the sub-layout did not "
            f"provide (layout={layout!r}). Missing passed rule(s): "
            f"{', '.join(missing)}"
        )


def rule_id(item_name, source_type, rule):
    """Public helper to build the rule ids used in coverage assertions."""
    return _rule_id(item_name, source_type, rule)
