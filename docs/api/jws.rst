JSON Web Signature
------------------

.. automodule:: josepy.jws
   :members:

Header coverage
===============

``JWS.coverage(policy)`` evaluates a declarative
:class:`josepy.jws.HeaderPolicy` against the payload and header of a parsed
signature. Only header parameters listed in the policy are required to be
signature covered; any other header parameter may still be read for display
but never counts as approval evidence.

.. code-block:: python

   from josepy.jws import HeaderPolicy

   policy = HeaderPolicy(required=["alg", "kid"])
   decision = jws.coverage(policy)
   decision.verify(public_key)

   decision.status      # ApprovalStatus
   decision.approved    # True only after verification and full coverage
   decision.failures    # Names the field and the governing policy
   decision.coverages   # Per-field HeaderCoverage
   decision.display_only       # Fields safe to show, not to approve with
   decision.approval_fields    # Fields that actually count

The same policy applies to compact, flattened JSON and general JSON
serializations. If a required field is absent or only present in the
unprotected header, the decision is ``rejected`` even when the signature
itself verifies. :meth:`josepy.jws.HeaderCoverageDecision.raise_for_errors`
raises :class:`josepy.errors.HeaderCoverageError`, exposing ``policy``,
``fields`` and ``reasons``.
