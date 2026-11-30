:mod:`macholib.releasecheck` --- Release decisions for dependency graphs
=====================================================================

.. module:: macholib.releasecheck
   :synopsis: Edge level release decisions for Mach-O dependency graphs

A macOS release check must decide on individual dependency references,
not on library names.  The same library name can be a tolerated optional
(weak) reference in one slice and a required (strong) reference in
another slice, and the same name can resolve to different files in
different loader contexts.

.. function:: evaluate_graph(graph, approvals=())

   Evaluates every :class:`macholib.MachOGraph.MachOEdge` in *graph*.

   An approval in *approvals* is a :class:`ReviewApproval` value from a
   previous review.  It waives only the exact reference it was recorded
   for: same loader, same slice, same load command and same requested
   path.  An approval for a missing weak reference does not waive a
   missing strong reference to the same library.

   Returns a :class:`ReleaseDecision`.  The result is ordered by edge
   identity and does not depend on the scan order used to build the
   graph.

.. function:: approval_for_edge(edge)

   Returns the :class:`ReviewApproval` that would waive *edge*.

.. function:: name_level_approval_leaks(decision)

   Returns the findings that a report would wrongly waive if it
   aggregated the edge decision into a library-name level approval.
   An empty result means the decision is safe to represent by name for
   that graph.

.. class:: ReleaseDecision

   .. attribute:: ready

      True when there are no blocking findings and no optional
      references still waiting for review.

   .. attribute:: findings

      All edge findings, in stable edge order.

   .. attribute:: blockers

      Missing strong references.  These must be resolved before a
      release can proceed.

   .. attribute:: pending

      Missing weak references that have not been approved yet.  These
      also hold up the release until reviewed.

   .. attribute:: waived

      The edges waived by a prior approval.
