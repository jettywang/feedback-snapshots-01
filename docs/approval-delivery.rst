Approval delivery: Compact receipts and complete JSON archives
==============================================================

This page records a delivery convention for systems that must send approval
material to both:

* legacy consumers that accept **only Compact JWS**, and
* a new archive that must retain the **complete JSON JWS**.

It is based on the behavior of :mod:`josepy.jws`, not on an assumption that
Compact and JSON serializations carry the same information.  A runnable
example lives in ``examples/approval_delivery.py``; its focused test suite is
``tests/approval_delivery_test.py``.

Format boundary in josepy
-------------------------

The relevant guarantees and limits are:

* :meth:`josepy.jws.JWS.to_compact` asserts that the JWS has exactly **one**
  signature.
* The same method asserts that ``alg`` is **not** in the unprotected header.
  It must be in the protected header.
* Compact serialization has no place for an unprotected header.  Any header
  value placed only in the unprotected header is silently discarded when
  :meth:`~josepy.jws.JWS.to_compact` is called.
* :meth:`josepy.jws.JWS.from_compact` reconstructs a single signature from the
  protected header.  It cannot recover dropped unprotected fields.
* :meth:`josepy.jws.JWS.to_partial_json` uses the flat form only when there is
  exactly one signature.  With two or more signatures it emits
  ``{"payload": ..., "signatures": [...]}``.
* :meth:`josepy.jws.JWS.verify` verifies every signature with one key and
  requires embedded ``jwk`` headers when no key is supplied.  Multi-approver
  archives should be verified **per signer**, not with one shared key.

Consequences:

* A single-approval release can be represented losslessly as a Compact JWS if
  every receipt claim is protected.
* A multi-approval release cannot be represented by one Compact JWS.
* A per-signer Compact receipt is a **projection** of the complete approval
  material, not proof of the complete approval condition.

Approval identity and versioning
--------------------------------

Bind each signature to all of the following protected claims:

``archive_id``
    Stable identifier of the release archive record.

``approval_version``
    The approval round.  The same payload may be approved again under a later
    version.

``approval_id``
    Unique identity of one approval within that version.

``signer``
    The approving principal.  Independent approvals must use distinct signers.

``required_approvals``
    Policy for this version (one or two in the examples).

``release_sha256``
    Digest of the exact release payload.

``approval_set_sha256``
    Digest of the complete intended approval set for this version.

The archive key is ``(archive_id, approval_version)``.  Never key or merge
receipts by payload digest: the same payload may legitimately appear in
multiple approval versions.  Never merge receipts after one successful
signature verification either: a valid signature proves one signer's approval,
not the complete approval condition.

A Compact receipt carries one signature and its protected claims.  Its
``approval_set_sha256`` makes the receipt traceable to the complete archive
version even though the complete material is not inside the receipt.

Delivery decision table
-----------------------

.. list-table::
   :header-rows: 1
   :widths: 24 18 22 20 16

   * - Situation
     - Generate legacy Compact
     - Complete conditions kept by
     - Archive JSON required
     - Action
   * - One required approval; receipt claims all protected
     - Yes, one complete receipt
     - Compact receipt **and** archive JSON
     - Yes
     - Deliver the complete Compact receipt.
   * - Two required approvals; legacy consumer needs only its own signed receipt
     - Yes, one Compact projection per signer
     - Archive JSON only
     - Yes
     - Deliver each consumer its own receipt; keep both signatures in JSON.
   * - Two required approvals; consumer needs proof of the complete condition
     - **No**
     - Approved new channel only
     - Yes
     - Use the approved new channel, or wait until it is available.
   * - Any release with no retained JSON archive
     - **No**
     - Nothing available yet
     - Required
     - Wait; a receipt cannot trace material that was not retained.
   * - Legacy signature has unprotected or missing receipt claims
     - **No**
     - Not guaranteed
     - Yes
     - Fix the signer to protect the claims before delivery.

"Legacy Compact" here always means a JWS with exactly one signature and a
protected ``alg``.  A two-signature JWS must never be passed to
``to_compact()``; josepy will raise ``AssertionError``.

Runnable verification
---------------------

Run the demonstration and the focused tests from the repository root:

.. code-block:: console

   .venv/bin/python examples/approval_delivery.py

   .venv/bin/python -m pytest -q -o addopts= tests/approval_delivery_test.py

The demonstration checks, using local test keys only:

1. A one-approval release produces a Compact receipt with exactly two dots,
   and the receipt verifies with the signer's public key.
2. A two-approval release retains two signatures and two protected approval
   headers in the JSON archive; each signature verifies independently.
3. A two-approval release refuses to produce a complete Compact receipt, but
   can produce one traceable projection per signer when the archive exists.
4. A consumer that requires complete conditions waits for the approved new
   channel instead of receiving an incomplete legacy artifact.
5. The same payload is approved again under a later version; the archive keeps
   ``v1``, ``v2`` and ``v3`` separately, with three distinct ``approval_id``
   values and one shared payload.

The focused test module additionally checks that:

* Compact serialization loses unprotected headers, as josepy documents.
* A missing protected claim blocks a receipt even if it was signed correctly.
* A tampered payload makes both claims and signatures fail review.
* Duplicate signers are rejected for two-approval releases.
* Re-parsing the archived v2 JSON preserves both signatures and version
  attribution.

Operational rules
-----------------

* Generate the complete JSON archive first; only then generate receipts.
* Keep ``payload`` bytes unchanged between signing and review.  Re-serializing
  JSON is not a stable byte-preserving operation.
* Verify each signature with the public key of its declared ``signer``.
* Do not use ``JWS.verify()`` as a stand-in for multi-approver review.  It
  applies one key to every signature and needs embedded ``jwk`` headers when no
  key is passed; a correctly formed two-approver archive can therefore raise
  ``josepy.Error("No key found")`` or return ``False`` under that helper.
* Treat a Compact receipt as proof of one approval.  Treat the complete
  condition as proven only by reviewing all signatures in the versioned JSON
  archive, or by the approved new channel.
* If the legacy consumer demands the complete condition for a multi-approval
  release, the legacy channel is the wrong channel.  Wait for the approved new
  channel rather than emitting a lossy artifact.
