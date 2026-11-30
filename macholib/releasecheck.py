"""
Release checks for Mach-O dependency graphs.

A release gate decision is made per dependency reference, not per library
name.  The same library name can be a tolerated optional (weak) reference
in one slice and a required (strong) reference in another slice, and the
same name can resolve to different files in different loader contexts.

This module consumes the edge data produced by
:class:`macholib.MachOGraph.MachOGraph` and evaluates each edge in the
report exactly once.
"""

from __future__ import absolute_import

import os
from collections import namedtuple

from macholib.MachOGraph import MachOEdge

__all__ = [
    "EdgeFinding",
    "ReleaseDecision",
    "ReviewApproval",
    "approval_for_edge",
    "evaluate_graph",
    "library_name",
    "name_level_approval_leaks",
]

ReviewApproval = namedtuple("ReviewApproval", "loader slice command path")


class EdgeFinding(object):
    """
    Outcome for one dependency edge.

    Equality is based on the full edge identity, not on the string value
    of the edge: ``MachOEdge`` subclasses ``str`` so a plain comparison
    would collapse two different references to the same library name.
    """

    __slots__ = ("edge", "status", "reason", "blocking")

    def __init__(self, edge, status, reason, blocking):
        self.edge = edge
        self.status = status
        self.reason = reason
        self.blocking = blocking

    def _key(self):
        return (self.edge.identity, self.status, self.reason, self.blocking)

    def __eq__(self, other):
        if not isinstance(other, EdgeFinding):
            return NotImplemented
        return self._key() == other._key()

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return hash(self._key())

    def __repr__(self):
        return "EdgeFinding(edge=%r, status=%r, reason=%r, blocking=%r)" % (
            self.edge,
            self.status,
            self.reason,
            self.blocking,
        )


def _slice_key(slice_info):
    return (slice_info.offset, slice_info.cputype, slice_info.cpusubtype)


def approval_for_edge(edge):
    """
    Approval scope for one reviewed reference.

    The approval names the loader, the slice, the load command kind and
    the requested path.  It intentionally does not name just the library
    and it does not depend on a resolved location, because a weak
    optional load is exactly the case where no location is available.
    """
    return ReviewApproval(
        edge.loader,
        _slice_key(edge.slice),
        edge.command,
        edge.requested,
    )


def _edge_order(edge):
    return (
        edge.loader,
        _slice_key(edge.slice),
        edge.command_index if edge.command_index is not None else -1,
        edge.command,
        edge.requested,
    )


def evaluate_graph(graph, approvals=()):
    """
    Evaluate every dependency edge of *graph* for a release decision.

    *approvals* is a collection of :class:`ReviewApproval` values from a
    previous review.  An approval waives only the exact edge it was
    recorded for.

    The result is independent of the order in which the graph was
    scanned or the order in which review approvals are supplied.
    """
    approvals = set(approvals)
    findings = []
    for edge_id in graph.graph.edges:
        _head, _tail, data = graph.graph.edges[edge_id]
        if not isinstance(data, MachOEdge):
            continue
        findings.append(_evaluate_edge(data, approvals))

    findings.sort(key=lambda finding: _edge_order(finding.edge))
    blockers = tuple(finding for finding in findings if finding.status == "blocked")
    pending = tuple(
        finding for finding in findings if finding.status == "pending-approval"
    )
    return ReleaseDecision(
        ready=not blockers and not pending,
        findings=tuple(findings),
        blockers=blockers,
        pending=pending,
    )


def library_name(path):
    """
    Library basename used by reports that aggregate findings by name.
    """
    return os.path.basename(path)


def name_level_approval_leaks(decision):
    """
    Report edges that a name based approval would wrongly waive.

    A report that aggregates an edge decision into a library-name level
    approval will treat the approved basename as approved everywhere.
    This helper returns the edges whose basename has at least one approved
    edge, but which were not themselves approved.  An empty result means
    the decision is safe to represent by name for this graph.
    """
    approved_names = {
        library_name(finding.edge.requested)
        for finding in decision.findings
        if finding.status == "approved-missing"
    }
    return tuple(
        finding
        for finding in decision.findings
        if finding.status != "approved-missing"
        and library_name(finding.edge.requested) in approved_names
    )


def _evaluate_edge(edge, approvals):
    if not edge.missing:
        return EdgeFinding(edge, "resolved", "resolved at review time", False)

    if edge.missing_is_tolerated():
        if approval_for_edge(edge) in approvals:
            return EdgeFinding(
                edge,
                "approved-missing",
                "optional dependency approved missing",
                False,
            )
        return EdgeFinding(
            edge,
            "pending-approval",
            "optional dependency requires review",
            False,
        )

    return EdgeFinding(
        edge, "blocked", "strong reference is not resolved", True
    )


class ReleaseDecision(object):
    """
    Outcome of evaluating a dependency graph.
    """

    def __init__(self, ready, findings, blockers, pending):
        self.ready = ready
        self.findings = findings
        self.blockers = blockers
        self.pending = pending

    @property
    def waived(self):
        return tuple(
            finding.edge
            for finding in self.findings
            if finding.status == "approved-missing"
        )

    def __repr__(self):
        return "<ReleaseDecision ready=%r findings=%r>" % (
            self.ready,
            len(self.findings),
        )

    def __eq__(self, other):
        if not isinstance(other, ReleaseDecision):
            return NotImplemented
        return self.ready == other.ready and self.findings == other.findings

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result
