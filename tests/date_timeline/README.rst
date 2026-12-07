Date-calibre regression across the 1900 and 1904 Excel epochs
==============================================================

Financial review merges several historical ``.xls`` workbooks into one
timeline. The same raw number can be an ordinary measurement, a date-formatted
cell, or a formula's cached result, and two workbooks may use different Excel
date bases. This package pins that behaviour with a fully independent time
model so that the business timeline only sorts dates whose origin is explicit.

Layout
------

``time_model.py``
    Reference serial<->datetime conversions built only on :mod:`datetime`.
    It never calls :mod:`xlrd.xldate`, so it is an independent oracle.

``scenario.py``
    Single source of truth for the scenario rows and the column roles in each
    workbook.

``build_fixtures.py``
    Writes minimal OOXML packages with the standard library, flips
    ``workbookPr/@date1904`` for the Mac-epoch file, exports BIFF8 ``.xls``
    via LibreOffice (``soffice``), then re-opens the result with xlrd to
    verify datemode, raw serials and format categories.

``fixtures/``
    Committed ``ledger_1900.xls`` and ``ledger_1904.xls``. Tests read these
    bytes; LibreOffice is only needed to regenerate them.

``biff_scan.py``
    Probes the raw Workbook stream through xlrd's own ``CompDoc`` parser to
    prove the third column is stored as BIFF FORMULA records (opcode
    ``0x0006``) carrying cached results, not NUMBER records.

``careful_reader.py``
    The production-shaped reader. Every fact comes from the real xlrd read
    path (cell type, XF index, format key/category, workbook datemode). The
    independent model has the final say on whether a serial is a real
    calendar date.

``doubles.py``
    Two deliberately wrong contrast readers: one forces one global epoch on
    every workbook, the other converts every numeric cell regardless of
    format. Tests name the exact workbook and cell each double corrupts.

``generate_evidence.py`` and ``evidence/``
    Produce the committed evidence table (JSON + CSV) and the independently
    sorted expected timeline.

Scenario coverage
-----------------

Both workbooks hold identical raw serials per row; only their datemode
differs. The metric and date columns swap position at the same cell index
between workbooks.

* ``time_only``: serial 0.5, a clock time with no calendar day.
* ``epoch_trap``: serial 35064.5 means 1995-12-31T12:00 in 1900 mode but
  2000-01-01T12:00 in 1904 mode.
* ``leap_border``: serial 60 is the fictional 1900-02-29 (blocked in the
  1900 workbook) but a real 1904-03-01 in the 1904 workbook.
* ``pre_epoch``: serial -1 is uninterpretable in 1900 mode but means
  1903-12-31 in 1904 mode.
* two fractional datetimes (1980 and 2021) make sorting non-trivial.

Confidence levels
-----------------

``confirmed``
    Date format plus a model-valid calendar date; eligible for the timeline.

``time_only``
    Date format with a serial in ``[0, 1)``; a clock time, never sorted as a
    calendar day.

``blocked``
    Date format but no valid calendar date under the workbook's own epoch.

``excluded_metric``
    Plain numeric cell; the raw value is never turned into a date.

A quirk worth pinning: ``xldate.xldate_as_datetime`` in xlrd 2.x silently maps
1900-mode serial 60 onto 1900-02-28 instead of rejecting it. The model gate in
``careful_reader.py`` downgrades that evidence to ``blocked``.

Rebuilding
----------

::

    python -m tests.date_timeline.build_fixtures
    python -m tests.date_timeline.generate_evidence
    python -m pytest tests/date_timeline/

LibreOffice's ``soffice`` must be on ``PATH`` (or set ``SOFFICE_BIN``) to
regenerate the fixtures. The committed fixtures keep the test run hermetic.
