Defined-name scope contract
===========================

Purpose
-------

A review tool that classifies data by a named range must know *which*
``<definedName>`` governs a given sheet. The workbook XML does not store a
sheet name on the definition. It stores a *position*, ``localSheetId``, and
the sheet name only appears inside the range text. This directory makes that
mapping executable and reproducible.

What XlsxWriter actually stores
-------------------------------

``Workbook.define_name()`` accepts two forms:

* ``wb.define_name("DataClass", "=Reference!$A$2:$C$12")``
  An unprefixed name is workbook-global. XlsxWriter stores the sentinel
  ``-1`` internally and omits the attribute at write time.
* ``wb.define_name("Operations!DataClass", "=Operations!$A$2:$C$24")``
  A prefixed name is local to one worksheet. XlsxWriter splits on the first
  ``!``, resolves the prefix through ``_get_sheet_index()`` **at call time**,
  and stores the worksheet object's zero-based ``index``.

On close, ``_prepare_defined_names()`` appends the generated
``_xlnm.Print_Area``/``Print_Titles``/``_FilterDatabase`` names using the
same positional index, sorts all names, and writes them in ``workbook.xml``:

* local: ``<definedName name="DataClass" localSheetId="0">...</definedName>``
* global: ``<definedName name="DataClass">...</definedName>`` (no attribute)

The authoritative code is ``xlsxwriter/workbook.py:697`` (``define_name``),
``xlsxwriter/workbook.py:994`` (``_add_sheet``), ``xlsxwriter/workbook.py:1327``
(``_prepare_defined_names``), and ``xlsxwriter/workbook.py:2078``
(``_write_defined_name``). The sheet identity triple is written by
``xlsxwriter/workbook.py:2014``.

Sheet identities and what changes on reorder
--------------------------------------------

.. list-table::
   :header-rows: 1

   * - XML fact
     - Meaning
     - Changes on reorder?
   * - position in ``<sheets>``
     - the value ``localSheetId`` indexes
     - **yes**; this is the only thing a local name is bound to
   * - ``name`` attribute
     - stable human identity; names are case-insensitive
     - no
   * - ``sheetId``
     - workbook-local sheet number; not a permanent GUID
     - yes in the samples (XlsxWriter renumbers by position)
   * - ``r:id`` -> ``Target``
     - package part holding the sheet
     - yes on insert/delete; stable for pure reorder in the samples

Consequence: an approval recorded as "localSheetId=0" is not proof that the
same worksheet is still governed after the sheet order changes. An approval
must be keyed by the name spelling plus the approved sheet name, and
re-resolved against the current ``<sheets>`` order. The range text is a
second, independent check on what the binding actually covers.

Resolution rule used by the audit
---------------------------------

For an unqualified name on sheet ``S``:

1. find the definition with the same spelling (case-insensitive) whose
   ``localSheetId`` equals ``S``'s position in ``<sheets>``;
2. otherwise fall back to the definition with no ``localSheetId``;
3. if neither exists, there is no binding and the review must stop.

That is Excel's scope order: local name first, workbook name second. The
audit deliberately does **not** use the range prefix to decide the scope.
It uses the prefix only as a policy cross-check, because a local name may
legitimately point at cells on another sheet.

Samples
-------

Run ``python dev/defined_name_scope/contract.py <outdir>``. It writes:

* ``scope_default.xlsx``: Operations, Experiments, Reference. Local names on
  Operations and Experiments; global ``DataClass`` pointing at Reference.
* ``scope_reordered.xlsx``: same definitions, sheets built in the order
  Reference, Operations, Experiments. Nothing else differs semantically.
* ``scope_sheetlist_reordered.xlsx``: the default package with only the
  ``<sheets>`` block rewritten to that order. This models post-processing an
  existing file, and is the dangerous case.
* ``scope_added_sheet.xlsx``: adds ``Archive`` after the three sheets; it has
  no local name and must resolve to the global definition.
* ``scope_mutated.xlsx``: a deliberately unsafe in-memory reorder after
  registration; a negative control, not a supported API use.

With the pinned properties the builder is byte-stable; SHA-256 of the five
samples is::

    052b1c254358a31e06aeca02b7832ae907117f6d2bd85d19ed6e15f47c3def0e  scope_added_sheet.xlsx
    5806ad096a43216af6714dfed902650e2eeea9feb5fd323182c1729cd6ed4a3d  scope_default.xlsx
    c1af81c3d89d146dfbdc7eb616746248419794d37a2a0ad37846023373854804  scope_mutated.xlsx
    50f101543780a18e762de34e13c02cfd9c1d0d832ad358b020b1dee5855ffb59  scope_reordered.xlsx
    d99d8639686f9767ddb450253268bca1bd2799fc62751d6e1e70459f56c2c937  scope_sheetlist_reordered.xlsx

Document properties are pinned in the builder so repeated runs produce
byte-identical files. Without that, ``docProps/core.xml`` contains
``datetime.now()`` (``xlsxwriter/core.py:51``) and package hashes differ.

Observed XML
~~~~~~~~~~~~

``scope_default.xlsx`` (``xl/workbook.xml``, indented for reading)::

    <sheets>
      <sheet name="Operations"  sheetId="1" r:id="rId1"/>
      <sheet name="Experiments" sheetId="2" r:id="rId2"/>
      <sheet name="Reference"   sheetId="3" r:id="rId3"/>
    </sheets>
    <definedNames>
      <definedName name="DataClass" localSheetId="1">Experiments!$A$2:$C$40</definedName>
      <definedName name="DataClass" localSheetId="0">Operations!$A$2:$C$24</definedName>
      <definedName name="DataClass">Reference!$A$2:$C$12</definedName>
    </definedNames>

``scope_reordered.xlsx`` differs only in ``<sheets>`` and in the positional
values::

    <sheets>
      <sheet name="Reference"   sheetId="1" r:id="rId1"/>
      <sheet name="Operations"  sheetId="2" r:id="rId2"/>
      <sheet name="Experiments" sheetId="3" r:id="rId3"/>
    </sheets>
    <definedNames>
      <definedName name="DataClass" localSheetId="2">Experiments!$A$2:$C$40</definedName>
      <definedName name="DataClass" localSheetId="1">Operations!$A$2:$C$24</definedName>
      <definedName name="DataClass">Reference!$A$2:$C$12</definedName>
    </definedNames>

Both are internally consistent: every ``localSheetId`` points at the sheet
whose name prefixes its range, and each ``r:id`` resolves to an existing
worksheet part with a content-type override. The audit reports
``structural problems: none`` for both.

Reordered at the package level
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``scope_sheetlist_reordered.xlsx`` reuses the default package and rewrites
only ``<sheets>``. ``localSheetId`` stays ``0``/``1``::

    <sheets>
      <sheet name="Reference"   sheetId="3" r:id="rId3"/>
      <sheet name="Operations"  sheetId="1" r:id="rId1"/>
      <sheet name="Experiments" sheetId="2" r:id="rId2"/>
    </sheets>
    <definedNames>
      <definedName name="DataClass" localSheetId="1">Experiments!$A$2:$C$40</definedName>
      <definedName name="DataClass" localSheetId="0">Operations!$A$2:$C$24</definedName>
      <definedName name="DataClass">Reference!$A$2:$C$12</definedName>
    </definedNames>

Now the review result flips:

* ``Operations`` (position 1) resolves to the *Experiments* range;
* ``Experiments`` (position 2) has no local match and falls back to the
  *Reference* global range;
* ``Reference`` (position 0) resolves to the *Operations* range.

Nothing in the package reports an error. ``sheetId`` and ``r:id`` still
match their original parts, which is exactly why ``localSheetId`` must be
validated against the current position map and not assumed.

Running the audit
-----------------

::

    python dev/defined_name_scope/audit.py FILE.xlsx \
        --probe DataClass:Operations \
        --probe DataClass:Experiments \
        --probe DataClass:Reference \
        --require-alignment

Exit codes: ``0`` clean, ``1`` structural defect / unanswered probe / an
alignment violation when ``--require-alignment`` is given, ``2`` unreadable
or unsafe input. The audit opens the package read-only, never extracts to
disk, refuses parts over 20 MB or with a compression ratio above 200, and
refuses any ``<!DOCTYPE``/``<!ENTITY`` declaration before parsing.

Tests
-----

::

    .venv/bin/python -m pytest -q -o addopts= dev/defined_name_scope/test_scope_contract.py

They assert position/part mapping in both orders, local-over-global
resolution, global fallback for a sheet without a local name, detection of
both stale-index samples, byte reproducibility, and the decision outcomes
below.

Approval decision table
-----------------------

Approvals are keyed by ``(spelling, approved sheet)`` and must record the
upstream range and the scope kind. Run ``decision.decide()`` against the new
workbook. The rule is executable in ``dev/defined_name_scope/decision.py``
and asserted in the tests; this table is its narrative form.

.. list-table::
   :header-rows: 1

   * - Prior approval
     - New workbook
     - Decision
     - Why
   * - ``DataClass`` on ``Operations``, local, ``Operations!$A$2:$C$24``
     - reordered sample still resolves local ``Operations`` with the same
       range
     - **carry over**
     - same effective scope sheet and same range
   * - ``DataClass`` on ``Experiments``, local,
       ``Experiments!$A$2:$C$40``
     - reordered sample still resolves local ``Experiments`` with the same
       range
     - **carry over**
     - same effective scope sheet and same range
   * - ``DataClass`` on ``Reference``, global, ``Reference!$A$2:$C$12``
     - still no local ``DataClass`` on ``Reference``; global range unchanged
     - **carry over**
     - same effective kind and range
   * - ``DataClass`` on any of the three, recorded as a local index
     - package-level reorder where ``localSheetId`` was not rewritten
     - **reconfirm**
     - the numeric index now names a different sheet. Measured on
       ``scope_sheetlist_reordered.xlsx``: ``Operations`` (prior local)
       now resolves to the *Experiments* range, ``Experiments`` (prior
       local) falls back to the *Reference* global range, and ``Reference``
       (prior global) now resolves to the *Operations* local range. All
       three approvals must be rechecked, and the last one is now governed
       by a different kind of scope entirely.
   * - ``DataClass`` on ``Archive``, local, an older range
     - new build keeps ``Archive`` but drops its local name, leaving only the
       global definition
     - **reconfirm**
     - the binding switched from a local definition to the global one, so the
       old context approval does not apply. A brand-new sheet with no local
       name is a separate case: it inherits the global range but has no prior
       approval at all, so it needs an initial review rather than a carry-over.
   * - any approval whose name no longer resolves on that surviving sheet
     - workbook with the sheet or both definitions removed
     - **revoke**
     - there is no definition to justify the class
   * - approval keyed only by a raw ``localSheetId`` value
     - any new build
     - **reconfirm**
     - positions are not identities; always re-key by sheet name and range

Handling rules for an integration
---------------------------------

1. Register local names *after* all sheets exist, using the public
   ``define_name()`` API, so the index snapshot matches the final order.
2. Never reorder ``worksheets_objs`` or rewrite ``<sheets>`` without also
   rewriting every local ``localSheetId``; XlsxWriter has no supported
   reorder API, so build in final order instead.
3. Resolve by sheet name and current position, then require the scope sheet
   of a local name to match the range prefix (``--require-alignment``) unless
   you have a reviewed reason for a cross-sheet range.
4. Reject duplicate spellings within one scope, including case variants
   (``DataClass`` vs ``dataclass``): XlsxWriter writes both, and Excel treats
   names case-insensitively.
5. Treat ``hidden="1"`` user names and ``_xlnm.`` internal names as review
   blocks, not as ordinary data-class definitions. A user-defined
   ``_xlnm.Print_Area`` is written alongside the generated one.
6. Prefix local names with the sheet name exactly as registered. Quoting is
   the documented Excel convention (``'Ops West'!DataClass``) and should be
   used for names that need quoting in formulas, but this parser also accepts
   the unquoted form. A sheet name containing ``!`` cannot be used as a local
   prefix at all: ``define_name()`` splits on the first ``!`` inside the
   quotes, then rejects the remainder as an invalid name. Rename such a sheet
   or keep the definition global.
7. For cross-workbook approvals, bind to the range text and sheet identity,
   not to ``sheetId`` or ``r:id``; the samples show both are positional.

Known XlsxWriter behaviours found while verifying
-------------------------------------------------

* ``define_name("Operations!DataClass", "=Experiments!...")`` succeeds with
  no warning. Scope and range need not agree; this is legal Excel but a
  review hazard.
* A duplicate local name is accepted and written twice; a case-variant
  duplicate is also accepted. There is no deduplication.
* ``define_name()`` is case-sensitive on the *sheet prefix* even though Excel
  sheet names are case-insensitive. ``"ops!DataClass"`` returns ``-1`` and
  warns ``Unknown sheet name``.
* ``define_name()`` has no notion of quoting when it splits a prefix. A quoted
  prefix with spaces works, but a sheet name containing ``!`` cannot be
  addressed locally; the prefix match stops at the first ``!`` even inside
  single quotes, so the remainder fails name validation.
* A local definition on a chartsheet is accepted and uses the chartsheet's
  position in ``<sheets>``; it occupies a ``localSheetId`` slot like any
  other sheet.
* ``veryHidden`` sheets still occupy ``localSheetId`` positions, while
  ``docProps/app.xml`` omits them from ``TitlesOfParts``. Never derive
  positions from ``app.xml``.
* ``docProps/app.xml`` labels local names as ``Sheet!Name`` but a global
  name as just ``Name``, so it cannot disambiguate same-spelled scopes.
