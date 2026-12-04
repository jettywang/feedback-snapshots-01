#
# Copyright (c) nexB Inc. and others. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/license-expression for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#
"""
Supply-chain license review that centrally merges declarations from two
approved lists and keeps a branch-level witness for every selected approved
license path.

The ordinary symbol equivalence behavior of :class:`license_expression.Licensing`
is intentionally untouched: this module only consumes the parser, the symbol
classes and their equality.  The review layer adds the auditable semantics the
supply-chain gate needs:

- :class:`LicenseList` is one named checklist (a "清单") of approved license
  expression rules.  Every rule keeps its stable id and its verbatim original
  expression text.
- :class:`MergedReviewCatalog` centrally merges two or more lists.  Their
  vocabularies are combined into a single :class:`~license_expression.Licensing`
  so that the same license name used in both lists resolves to one canonical
  symbol, while every matched branch still references its own list and rule.
- Rules and declarations are expanded into disjunctive normal form (DNF)
  paths: each path is a conjunction of atomic license conditions and each
  condition records its coordinate in the original parsed tree.
- :meth:`MergedReviewCatalog.audit` matches a component declaration against the
  merged rules and returns an :class:`AuditReport`.  Each selected path is a
  :class:`PathMatch` carrying the selected branch, its condition coordinates,
  the verbatim rule/declaration texts and the referenced list/rule ids.
  Paths that do not match carry the missing/extra conditions that explain why
  the same license name acting as an OR choice in one list does not satisfy an
  AND joint requirement in another list.

The default ``exact`` correspondence mode compares the canonical condition
sets of a declaration DNF path and a rule DNF path: atom order, parentheses
and case/alias spelling do not matter after expansion and rearrangement.  The
``covers`` mode additionally accepts a rule path whose conditions are a subset
of a declared configuration.

Reports are JSON-serializable and can be re-derived from the stored original
texts with :meth:`MergedReviewCatalog.reaudit`.

The reference two-list scenario used by the regression suite and the command
line demo is built by :func:`build_reference_catalog`.

Example::

    >>> catalog = build_reference_catalog()
    >>> report = catalog.audit("MIT")
    >>> report.approved
    True
    >>> sorted(m.list_id for m in report.selected_paths)
    ['LIST-CHOICE', 'LIST-CHOICE']
    >>> joint_list = report.list_audits[1]
    >>> joint_list.list_ref.list_id
    'LIST-JOINT'
    >>> joint_list.rule_audits[0].status
    'unmet'
    >>> gap = joint_list.rule_audits[0].gaps[0]
    >>> gap.missing
    ('GPL-2.0',)
"""

from __future__ import annotations

import itertools
import json
from dataclasses import dataclass
from typing import Any

from license_expression import BaseSymbol
from license_expression import LicenseSymbol
from license_expression import LicenseWithExceptionSymbol
from license_expression import Licensing
from license_expression import AND as AndNode
from license_expression import OR as OrNode
from license_expression import as_symbols


#: Branch correspondence mode: the rule path and the declaration path must
#: have exactly the same canonical condition set.  This preserves the role of
#: a same-named license (OR alternative vs AND conjunct).
MATCH_EXACT = "exact"

#: Branch correspondence mode: every condition of the rule path must be
#: present in the declaration configuration (the rule path is a subset).
MATCH_COVERS = "covers"

KIND_LICENSE = "license"
KIND_WITH = "with"

STATUS_MATCHED = "matched"
STATUS_UNMET = "unmet"

REPORT_FORMAT = "license-expression.supply-chain-audit/v1"


class SupplyChainReviewError(Exception):
    """Raised when a supply-chain review catalog or report is invalid."""


@dataclass(frozen=True)
class ListRef:
    """Provenance reference to one named approved license list."""

    list_id: str
    name: str
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable mapping."""
        return {
            "list_id": self.list_id,
            "name": self.name,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ListRef":
        """Rebuild a :class:`ListRef` from a mapping."""
        return cls(
            list_id=data["list_id"],
            name=data["name"],
            description=data.get("description", ""),
        )


@dataclass(frozen=True)
class Rule:
    """
    One approved license expression rule belonging to a :class:`LicenseList`.

    ``expression`` is always the verbatim original rule text; the parsed and
    expanded form is derived by the catalog and never replaces it.
    """

    rule_id: str
    expression: str
    list_ref: ListRef
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable mapping including the owning list."""
        return {
            "rule_id": self.rule_id,
            "expression": self.expression,
            "note": self.note,
            "list": self.list_ref.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Rule":
        """Rebuild a :class:`Rule` from a mapping."""
        return cls(
            rule_id=data["rule_id"],
            expression=data["expression"],
            list_ref=ListRef.from_dict(data["list"]),
            note=data.get("note", ""),
        )


class LicenseList:
    """
    A named checklist of approved license rules and its license vocabulary.

    ``rules`` accepts :class:`Rule` objects, plain expression strings (an id is
    generated), or ``(rule_id, expression)`` / ``(rule_id, expression, note)``
    tuples.  ``symbols`` is an optional sequence of strings or
    :class:`LicenseSymbol`-like vocabulary entries (keys and aliases) used to
    canonicalize the expressions of this list.
    """

    def __init__(
        self,
        list_id: str,
        name: str,
        rules: tuple[Rule | str | tuple, ...] | list[Rule | str | tuple],
        symbols: tuple | list = (),
        description: str = "",
    ):
        if not list_id:
            raise SupplyChainReviewError("A license list requires a non-empty list_id.")
        if not name:
            raise SupplyChainReviewError(f"License list {list_id!r} requires a name.")
        self.list_ref = ListRef(list_id=list_id, name=name, description=description)
        self.symbol_specs = tuple(symbols or ())
        self.rules = tuple(_coerce_rules(rules, self.list_ref))

    def __repr__(self) -> str:
        return f"LicenseList(list_id={self.list_ref.list_id!r}, rules={len(self.rules)})"


@dataclass(frozen=True)
class Condition:
    """
    One atomic license condition inside an expanded path.

    For a plain license ``label`` is its canonical key; for a ``WITH``
    composite ``label`` is ``"LICENSE WITH EXCEPTION"`` and the composite is
    treated as one atomic condition (a bare license never satisfies a WITH
    path).  ``tree_path`` is the tuple of child indices navigating from the
    root of the original parsed expression to this atom.
    """

    label: str
    kind: str
    license_key: str
    exception_key: str | None = None
    tree_path: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable mapping."""
        return {
            "label": self.label,
            "kind": self.kind,
            "license_key": self.license_key,
            "exception_key": self.exception_key,
            "tree_path": list(self.tree_path),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Condition":
        """Rebuild a :class:`Condition` from a mapping."""
        return cls(
            label=data["label"],
            kind=data["kind"],
            license_key=data["license_key"],
            exception_key=data.get("exception_key"),
            tree_path=tuple(data.get("tree_path", ())),
        )


@dataclass(frozen=True)
class PathTerm:
    """One DNF path: an ordered conjunction of :class:`Condition`."""

    index: int
    conditions: tuple[Condition, ...]
    labels: frozenset[str]

    @property
    def branch_expression(self) -> str:
        """Render the branch combination preserving original condition order."""
        return " AND ".join(condition.label for condition in self.conditions)

    def signature(self) -> tuple[str, ...]:
        """Return the canonical condition-label tuple in path order."""
        return tuple(condition.label for condition in self.conditions)


@dataclass(frozen=True)
class PathMatch:
    """A witness that one declaration path selected one approved rule path."""

    list_id: str
    list_name: str
    rule_id: str
    rule_expression: str
    rule_term_index: int
    selected_branch: str
    conditions: tuple[Condition, ...]
    declaration_expression: str
    declaration_term_index: int
    declaration_branch: str
    match_mode: str

    @property
    def condition_labels(self) -> tuple[str, ...]:
        """Return the selected condition labels in rule-path order."""
        return tuple(condition.label for condition in self.conditions)

    @property
    def signature(self) -> tuple[str, ...]:
        """Stable identity of this selection for re-audit comparisons."""
        return (
            self.list_id,
            self.rule_id,
            self.rule_term_index,
            self.condition_labels,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable mapping preserving the full witness."""
        return {
            "list_id": self.list_id,
            "list_name": self.list_name,
            "rule_id": self.rule_id,
            "rule_expression": self.rule_expression,
            "rule_term_index": self.rule_term_index,
            "selected_branch": self.selected_branch,
            "conditions": [condition.to_dict() for condition in self.conditions],
            "declaration_expression": self.declaration_expression,
            "declaration_term_index": self.declaration_term_index,
            "declaration_branch": self.declaration_branch,
            "match_mode": self.match_mode,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PathMatch":
        """Rebuild a :class:`PathMatch` from a mapping."""
        return cls(
            list_id=data["list_id"],
            list_name=data["list_name"],
            rule_id=data["rule_id"],
            rule_expression=data["rule_expression"],
            rule_term_index=data["rule_term_index"],
            selected_branch=data["selected_branch"],
            conditions=tuple(Condition.from_dict(c) for c in data["conditions"]),
            declaration_expression=data["declaration_expression"],
            declaration_term_index=data["declaration_term_index"],
            declaration_branch=data["declaration_branch"],
            match_mode=data["match_mode"],
        )


@dataclass(frozen=True)
class PathGap:
    """Explain why an approved rule path did not correspond to a declaration."""

    rule_term_index: int
    branch_expression: str
    missing: tuple[str, ...]
    extra: tuple[str, ...]
    best_declaration_term_index: int | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable mapping."""
        return {
            "rule_term_index": self.rule_term_index,
            "branch_expression": self.branch_expression,
            "missing": list(self.missing),
            "extra": list(self.extra),
            "best_declaration_term_index": self.best_declaration_term_index,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PathGap":
        """Rebuild a :class:`PathGap` from a mapping."""
        return cls(
            rule_term_index=data["rule_term_index"],
            branch_expression=data["branch_expression"],
            missing=tuple(data.get("missing", ())),
            extra=tuple(data.get("extra", ())),
            best_declaration_term_index=data.get("best_declaration_term_index"),
        )


@dataclass
class RuleAudit:
    """Audit outcome for a single rule."""

    rule: Rule
    status: str
    matches: list[PathMatch]
    gaps: list[PathGap]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable mapping."""
        return {
            "rule": self.rule.to_dict(),
            "status": self.status,
            "matches": [match.to_dict() for match in self.matches],
            "gaps": [gap.to_dict() for gap in self.gaps],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RuleAudit":
        """Rebuild a :class:`RuleAudit` from a mapping."""
        return cls(
            rule=Rule.from_dict(data["rule"]),
            status=data["status"],
            matches=[PathMatch.from_dict(m) for m in data.get("matches", [])],
            gaps=[PathGap.from_dict(g) for g in data.get("gaps", [])],
        )


@dataclass
class ListAudit:
    """Audit outcome for one :class:`LicenseList`."""

    list_ref: ListRef
    rule_audits: list[RuleAudit]

    @property
    def matched(self) -> bool:
        """Return True if at least one rule of this list selected a path."""
        return any(rule_audit.status == STATUS_MATCHED for rule_audit in self.rule_audits)

    @property
    def selected_paths(self) -> list[PathMatch]:
        """Return all selected path witnesses of this list in rule order."""
        return [match for rule_audit in self.rule_audits for match in rule_audit.matches]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable mapping."""
        return {
            "list": self.list_ref.to_dict(),
            "matched": self.matched,
            "rules": [rule_audit.to_dict() for rule_audit in self.rule_audits],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ListAudit":
        """Rebuild a :class:`ListAudit` from a mapping."""
        return cls(
            list_ref=ListRef.from_dict(data["list"]),
            rule_audits=[RuleAudit.from_dict(r) for r in data.get("rules", [])],
        )


@dataclass
class AuditReport:
    """The complete branch-level audit report for one declaration."""

    declaration_original: str
    declaration_normalized: str | None
    match_mode: str
    list_audits: list[ListAudit]

    @property
    def selected_paths(self) -> list[PathMatch]:
        """Return every selected witness across all lists, in catalog order."""
        return [match for list_audit in self.list_audits for match in list_audit.selected_paths]

    @property
    def approved(self) -> bool:
        """Return True when the merged catalog selected at least one path."""
        return bool(self.selected_paths)

    @property
    def approved_list_ids(self) -> list[str]:
        """Return the ids of lists with at least one selected path, in order."""
        approved = []
        for list_audit in self.list_audits:
            if list_audit.matched and list_audit.list_ref.list_id not in approved:
                approved.append(list_audit.list_ref.list_id)
        return approved

    @property
    def selected_signature(self) -> tuple[tuple[str, ...], ...]:
        """Return a stable comparison signature of all selected witnesses."""
        return tuple(match.signature for match in self.selected_paths)

    def to_dict(self) -> dict[str, Any]:
        """Return a fully JSON-serializable report mapping."""
        return {
            "format": REPORT_FORMAT,
            "declaration_original": self.declaration_original,
            "declaration_normalized": self.declaration_normalized,
            "match_mode": self.match_mode,
            "approved": self.approved,
            "approved_list_ids": self.approved_list_ids,
            "lists": [list_audit.to_dict() for list_audit in self.list_audits],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuditReport":
        """Rebuild an :class:`AuditReport` from a JSON-compatible mapping."""
        return cls(
            declaration_original=data["declaration_original"],
            declaration_normalized=data.get("declaration_normalized"),
            match_mode=data.get("match_mode", MATCH_EXACT),
            list_audits=[ListAudit.from_dict(item) for item in data.get("lists", [])],
        )

    def to_json(self, indent: int = 2, ensure_ascii: bool = False) -> str:
        """Serialize the report to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=ensure_ascii)

    def render_text(self) -> str:
        """Render a compact human-readable audit summary."""
        lines = [
            "Supply-chain license audit",
            f"  declaration : {self.declaration_original}",
            f"  normalized  : {self.declaration_normalized or ''}",
            f"  match mode  : {self.match_mode}",
            f"  verdict     : {'APPROVED' if self.approved else 'DENIED'}"
            f" via {len(self.selected_paths)} selected path(s)",
        ]
        for list_audit in self.list_audits:
            ref = list_audit.list_ref
            lines.append(
                f"  list {ref.list_id} ({ref.name}): "
                f"{'MATCHED' if list_audit.matched else 'UNMET'}"
            )
            for rule_audit in list_audit.rule_audits:
                rule = rule_audit.rule
                if rule_audit.matches:
                    for match in rule_audit.matches:
                        lines.append(
                            f"    [selected] {rule.rule_id} branch {match.selected_branch!r} "
                            f"from original rule {rule.expression!r} "
                            f"(path #{match.rule_term_index}, "
                            f"coords={[list(c.tree_path) for c in match.conditions]})"
                        )
                for gap in rule_audit.gaps:
                    reasons = []
                    if gap.missing:
                        reasons.append(f"missing {', '.join(gap.missing)}")
                    if gap.extra:
                        reasons.append(f"extra in declaration {', '.join(gap.extra)}")
                    detail = "; ".join(reasons) or "no corresponding path"
                    lines.append(
                        f"    [gap]      {rule.rule_id} path {gap.branch_expression!r} "
                        f"({detail})"
                    )
        return "\n".join(lines)


def write_report(path: str, report: AuditReport) -> str:
    """Write ``report`` as JSON to ``path`` and return the path."""
    with open(path, "w", encoding="utf-8") as output:
        json.dump(report.to_dict(), output, indent=2, ensure_ascii=False)
    return path


def read_report(path: str) -> AuditReport:
    """Read an :class:`AuditReport` previously written by :func:`write_report`."""
    with open(path, encoding="utf-8") as input_file:
        return AuditReport.from_dict(json.load(input_file))


def _coerce_rules(rules, list_ref: ListRef) -> tuple[Rule, ...]:
    """Normalize rule specs into :class:`Rule` objects bound to ``list_ref``."""
    coerced = []
    for index, spec in enumerate(rules, start=1):
        if isinstance(spec, Rule):
            if spec.list_ref == list_ref:
                coerced.append(spec)
            else:
                coerced.append(
                    Rule(
                        rule_id=spec.rule_id,
                        expression=spec.expression,
                        list_ref=list_ref,
                        note=spec.note,
                    )
                )
        elif isinstance(spec, str):
            coerced.append(
                Rule(
                    rule_id=f"{list_ref.list_id}-R{index}",
                    expression=spec,
                    list_ref=list_ref,
                )
            )
        elif isinstance(spec, tuple):
            if len(spec) == 2:
                rule_id, expression = spec
                note = ""
            elif len(spec) == 3:
                rule_id, expression, note = spec
            else:
                raise SupplyChainReviewError(
                    f"Rule tuple must be (rule_id, expression) or "
                    f"(rule_id, expression, note): {spec!r}"
                )
            coerced.append(
                Rule(rule_id=rule_id, expression=expression, list_ref=list_ref, note=note)
            )
        else:
            raise SupplyChainReviewError(
                f"Unsupported rule specification for list {list_ref.list_id!r}: {spec!r}"
            )
    return tuple(coerced)


def atom_label(atom: BaseSymbol) -> str:
    """Return the stable canonical label of a parsed leaf atom."""
    if isinstance(atom, LicenseWithExceptionSymbol):
        return str(atom)
    return atom.key


def condition_from_atom(atom: BaseSymbol, tree_path: tuple[int, ...]) -> Condition:
    """Build a :class:`Condition` witness from a parsed leaf atom."""
    if isinstance(atom, LicenseWithExceptionSymbol):
        return Condition(
            label=str(atom),
            kind=KIND_WITH,
            license_key=atom.license_symbol.key,
            exception_key=atom.exception_symbol.key,
            tree_path=tuple(tree_path),
        )
    return Condition(
        label=atom.key,
        kind=KIND_LICENSE,
        license_key=atom.key,
        exception_key=None,
        tree_path=tuple(tree_path),
    )


def _dedupe_bindings(bindings):
    """Drop repeated atom labels within one expanded term, keeping first."""
    seen = set()
    unique = []
    for atom, tree_path in bindings:
        label = atom_label(atom)
        if label in seen:
            continue
        seen.add(label)
        unique.append((atom, tree_path))
    return unique


def expand_dnf(
    node, tree_path: tuple[int, ...] = ()
) -> list[list[tuple[BaseSymbol, tuple[int, ...]]]]:
    """
    Expand a parsed expression node into DNF binding terms.

    Return a list of terms; each term is a list of ``(atom, tree_path)``
    bindings.  Nested AND is flattened and AND is distributed over OR.  The
    coordinate is the child-index route in the original parsed tree, so every
    condition can be located back in the original expression.
    """
    if isinstance(node, BaseSymbol):
        return [[(node, tuple(tree_path))]]

    if isinstance(node, OrNode):
        terms = []
        for index, arg in enumerate(node.args):
            terms.extend(expand_dnf(arg, tree_path + (index,)))
        return terms

    if isinstance(node, AndNode):
        child_terms = [expand_dnf(arg, tree_path + (index,)) for index, arg in enumerate(node.args)]
        terms = []
        for combination in itertools.product(*child_terms):
            bindings = [binding for child_term in combination for binding in child_term]
            terms.append(_dedupe_bindings(bindings))
        return terms

    raise SupplyChainReviewError(f"Unsupported expression node type: {type(node).__name__}")


def build_path_terms(raw_terms) -> tuple[PathTerm, ...]:
    """Convert raw :func:`expand_dnf` bindings into :class:`PathTerm`."""
    terms = []
    for index, bindings in enumerate(raw_terms):
        conditions = tuple(condition_from_atom(atom, coordinate) for atom, coordinate in bindings)
        terms.append(
            PathTerm(
                index=index,
                conditions=conditions,
                labels=frozenset(condition.label for condition in conditions),
            )
        )
    return terms


def _merge_symbol_specs(lists, extra_symbols):
    """Merge the vocabularies of all lists into unique canonical symbols."""
    specs = list(extra_symbols or ())
    for license_list in lists:
        specs.extend(license_list.symbol_specs)

    merged = {}
    order = []
    for spec in specs:
        for symbol in as_symbols([spec]):
            key = symbol.key
            lower_key = key.lower()
            aliases = tuple(getattr(symbol, "aliases", ()) or ())
            is_exception = bool(getattr(symbol, "is_exception", False))
            if lower_key not in merged:
                merged[lower_key] = LicenseSymbol(
                    key=key,
                    aliases=aliases,
                    is_exception=is_exception,
                )
                order.append(lower_key)
            else:
                current = merged[lower_key]
                merged_aliases = tuple(dict.fromkeys(tuple(current.aliases) + aliases))
                merged[lower_key] = LicenseSymbol(
                    key=current.key,
                    aliases=merged_aliases,
                    is_exception=current.is_exception or is_exception,
                )
    return [merged[lower_key] for lower_key in order]


class MergedReviewCatalog:
    """Central review catalog merging two or more :class:`LicenseList`."""

    def __init__(self, lists, symbols=()):
        if not lists:
            raise SupplyChainReviewError("At least one LicenseList is required to merge.")
        self.lists = tuple(lists)
        merged_symbols = _merge_symbol_specs(self.lists, symbols)
        # One shared Licensing gives canonical symbol identity across lists
        # while rule provenance stays attached to each Rule.
        self.licensing = Licensing(merged_symbols)

        self._parsed_rules: dict[tuple[str, str], tuple[Rule, object, tuple[PathTerm, ...]]] = {}
        for license_list in self.lists:
            for rule in license_list.rules:
                parsed = self.licensing.parse(rule.expression)
                if parsed is None:
                    raise SupplyChainReviewError(
                        f"Rule {rule.rule_id!r} of list {license_list.list_ref.list_id!r} "
                        "has an empty expression."
                    )
                paths = build_path_terms(expand_dnf(parsed))
                self._parsed_rules[(license_list.list_ref.list_id, rule.rule_id)] = (
                    rule,
                    parsed,
                    paths,
                )

    def parse(self, expression: str):
        """Parse ``expression`` with the merged catalog vocabulary."""
        return self.licensing.parse(expression)

    def expand_paths(self, expression: str) -> tuple[PathTerm, ...]:
        """Parse ``expression`` and return its expanded DNF paths."""
        parsed = self.licensing.parse(expression)
        if parsed is None:
            return ()
        return build_path_terms(expand_dnf(parsed))

    def evaluate(self, expression: str, assignment: dict[str, bool]) -> bool:
        """
        Evaluate an original ``expression`` under a label->bool assignment.

        Leaf labels are canonical keys (``MIT``) or ``"LICENSE WITH EXCEPTION"``
        for WITH composites.  Missing labels default to False.  This uses the
        library boolean engine and is provided for direct re-checks; the
        regression suite also evaluates the same originals with an independent
        hand-written evaluator.
        """
        parsed = self.licensing.parse(expression)
        if parsed is None:
            raise SupplyChainReviewError("Cannot evaluate an empty expression.")
        symbols = self.licensing.license_symbols(parsed, unique=False, decompose=False)
        kwargs = {
            atom_label(symbol): bool(assignment.get(atom_label(symbol), False))
            for symbol in symbols
        }
        return bool(parsed(**kwargs))

    def merge_statements(self, relation: str = "OR", list_ids=None) -> str:
        """
        Combine the catalog rule expressions into one rendered expression.

        This is the literal "central merge" of the list statements.  The
        branch-level audit :meth:`audit` is the provenance-preserving path;
        this helper returns the single combined boolean expression.  ``relation``
        is ``"OR"`` (any approved rule, the default union) or ``"AND"``
        (every rule must hold).  When ``list_ids`` is given only those lists
        are merged.
        """
        relation_upper = (relation or "").upper()
        if relation_upper not in ("AND", "OR"):
            raise SupplyChainReviewError(f"relation must be AND or OR, got {relation!r}")
        wanted = set(list_ids) if list_ids else None
        parsed_rules = []
        for license_list in self.lists:
            list_id = license_list.list_ref.list_id
            if wanted is not None and list_id not in wanted:
                continue
            for rule in license_list.rules:
                parsed_rules.append(self._parsed_rules[(list_id, rule.rule_id)][1])
        if not parsed_rules:
            raise SupplyChainReviewError("No rules matched the merge selection.")
        if len(parsed_rules) == 1:
            return parsed_rules[0].render(template="{symbol.key}")
        operator = self.licensing.OR if relation_upper == "OR" else self.licensing.AND
        return operator(*parsed_rules).render(template="{symbol.key}")

    def audit(self, declaration: str, mode: str = MATCH_EXACT) -> AuditReport:
        """
        Audit a component ``declaration`` string against the merged lists.

        Return an :class:`AuditReport` with per-list outcomes and one
        :class:`PathMatch` per selected approved branch.  The original
        declaration text and every rule text are retained in the report so the
        combination conditions can be re-checked from the originals.
        """
        if mode not in (MATCH_EXACT, MATCH_COVERS):
            raise SupplyChainReviewError(f"Unknown match mode: {mode!r}")
        if not isinstance(declaration, str):
            raise TypeError("declaration must be the original license expression string.")

        parsed_declaration = self.licensing.parse(declaration)
        if parsed_declaration is None:
            raise SupplyChainReviewError("declaration expression must not be empty.")
        declaration_terms = build_path_terms(expand_dnf(parsed_declaration))
        declaration_normalized = parsed_declaration.render(template="{symbol.key}")

        list_audits = []
        for license_list in self.lists:
            rule_audits = []
            for rule in license_list.rules:
                _, _, rule_terms = self._parsed_rules[(license_list.list_ref.list_id, rule.rule_id)]
                matches = []
                gaps = []
                for rule_term in rule_terms:
                    term_matches = []
                    best_gap = None
                    for declaration_index, declaration_term in enumerate(declaration_terms):
                        required = rule_term.labels
                        declared = declaration_term.labels
                        missing = required - declared
                        extra = declared - required

                        if mode == MATCH_EXACT:
                            is_match = required == declared
                        else:
                            is_match = not missing

                        if is_match:
                            term_matches.append(
                                PathMatch(
                                    list_id=rule.list_ref.list_id,
                                    list_name=rule.list_ref.name,
                                    rule_id=rule.rule_id,
                                    rule_expression=rule.expression,
                                    rule_term_index=rule_term.index,
                                    selected_branch=rule_term.branch_expression,
                                    conditions=rule_term.conditions,
                                    declaration_expression=declaration,
                                    declaration_term_index=declaration_index,
                                    declaration_branch=declaration_term.branch_expression,
                                    match_mode=mode,
                                )
                            )
                            break

                        gap_score = (len(missing), len(extra))
                        if best_gap is None or gap_score < best_gap[0]:
                            best_gap = (gap_score, declaration_index, missing, extra)

                    if term_matches:
                        matches.extend(term_matches)
                    elif best_gap is not None:
                        _, declaration_index, missing, extra = best_gap
                        gaps.append(
                            PathGap(
                                rule_term_index=rule_term.index,
                                branch_expression=rule_term.branch_expression,
                                missing=tuple(sorted(missing)),
                                extra=tuple(sorted(extra)) if mode == MATCH_EXACT else (),
                                best_declaration_term_index=declaration_index,
                            )
                        )

                rule_audits.append(
                    RuleAudit(
                        rule=rule,
                        status=STATUS_MATCHED if matches else STATUS_UNMET,
                        matches=matches,
                        gaps=gaps,
                    )
                )
            list_audits.append(ListAudit(list_ref=license_list.list_ref, rule_audits=rule_audits))

        return AuditReport(
            declaration_original=declaration,
            declaration_normalized=declaration_normalized,
            match_mode=mode,
            list_audits=list_audits,
        )

    def reaudit(self, report: AuditReport) -> AuditReport:
        """Re-run the audit from the original texts stored in ``report``."""
        return self.audit(report.declaration_original, mode=report.match_mode)


def build_reference_catalog() -> MergedReviewCatalog:
    """
    Build the reference two-list scenario for regressions and the demo.

    ``LIST-CHOICE`` (OSPO 开源任选清单) uses the shared ``MIT`` name as an OR
    alternative (``MIT OR Apache-2.0``), including a rearranged/aliased rule.
    ``LIST-JOINT`` (法务共担清单) uses the same canonical ``MIT`` name as a
    required AND conjunct (``MIT AND GPL-2.0``), plus a rearranged rule, a
    nested expansion rule and a mandatory WITH-exception rule.
    """
    choice_ref = ListRef(
        list_id="LIST-CHOICE",
        name="OSPO 开源任选清单",
        description="Each OR branch is an independently selectable approved path.",
    )
    joint_ref = ListRef(
        list_id="LIST-JOINT",
        name="法务共担清单",
        description="All AND conjuncts (and WITH clauses) must be jointly satisfied.",
    )

    choice_list = LicenseList(
        list_id=choice_ref.list_id,
        name=choice_ref.name,
        description=choice_ref.description,
        symbols=[
            LicenseSymbol("MIT", aliases=("mit", "MIT License")),
            LicenseSymbol("Apache-2.0", aliases=("apache-2.0", "Apache License 2.0")),
        ],
        rules=[
            ("CHOICE-MIT-APACHE", "MIT OR Apache-2.0"),
            ("CHOICE-REARRANGED", "Apache-2.0 OR mit"),
        ],
    )
    joint_list = LicenseList(
        list_id=joint_ref.list_id,
        name=joint_ref.name,
        description=joint_ref.description,
        symbols=[
            LicenseSymbol("MIT", aliases=("mit",)),
            LicenseSymbol("GPL-2.0", aliases=("gpl-2.0", "GPL v2")),
            LicenseSymbol("LGPL-2.1", aliases=("lgpl-2.1",)),
            LicenseSymbol("Classpath-exception", is_exception=True),
        ],
        rules=[
            ("JOINT-MIT-GPL", "MIT AND GPL-2.0"),
            ("JOINT-REARRANGED", "GPL-2.0 AND MIT"),
            ("EXPAND-MITORLGPL-AND-GPL", "(MIT OR LGPL-2.1) AND GPL-2.0"),
            ("WITH-GPLCE-AND-MIT", "GPL-2.0 WITH Classpath-exception AND MIT"),
        ],
    )
    return MergedReviewCatalog([choice_list, joint_list])


def _main() -> None:
    catalog = build_reference_catalog()
    declarations = (
        "MIT",
        "Apache-2.0",
        "MIT AND GPL-2.0",
        "LGPL-2.1 AND GPL-2.0",
        "GPL-2.0 WITH Classpath-exception AND MIT",
        "MIT OR Apache-2.0",
    )
    for declaration in declarations:
        print(catalog.audit(declaration).render_text())
        print()


if __name__ == "__main__":
    _main()
