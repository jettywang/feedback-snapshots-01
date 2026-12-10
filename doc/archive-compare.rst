.. module:: dns.archivecompare
.. _archive-compare:

Archived Answer Comparison
==========================

The :mod:`dns.archivecompare` module implements the backup comparison
workflow used to check transferred DNS answers for duplicate canonical owner
names.  Archives are sequences of length-prefixed DNS wire messages (a
two-byte big-endian frame length followed by the message bytes).

Names are grouped with the ordinary :class:`dns.name.Name` equality and
ordering rules: owner names that differ only in letter case are equal, the
DNSSEC canonical ordering is used for report output, and relative versus
absolute names remain distinct.  The module never re-normalizes a damaged
name to force a match.

Every answer owner is decoded through the strict wire name entry point and
its RR fixed header and declared RDATA length are checked against the frame
boundary.  A name whose tail is incomplete -- for example a missing root
terminator at the end of a truncated frame -- is reported as a
:class:`~dns.archivecompare.FailureRecord` attributed to its source answer
range instead of becoming a deduplication key.  This prevents a truncated
name from being completed by the first byte of the following RR header and
merging into the preceding same-name record.

Reports are order-normalized: canonical groups are sorted with
:class:`dns.name.Name` ordering and members and failures are sorted by stable
source locators.  The same corpus processed in different access orders
therefore yields equal reports and identical digests and attribution.

Command line
------------

.. code-block:: shell

   python -m dns.archivecompare backup.archive --json
   python -m dns.archivecompare backup.archive            # human-readable summary
   python -m dns.archivecompare - < backup.archive --fail-on-errors

API
---

.. automodule:: dns.archivecompare
   :members:
