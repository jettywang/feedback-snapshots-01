Loading worksheets on demand
=============================

.. currentmodule:: xlrd.book

This feature, new in version 0.7.1, is governed by the ``on_demand`` argument
to the :func:`~xlrd.open_workbook` function and allows saving memory and time by
loading only those sheets that the caller is interested in, and releasing sheets
when no longer required.

``on_demand=False`` (default):
  No change. :func:`~xlrd.open_workbook` loads global data
  and all sheets, releases resources no longer required (principally the
  :class:`str` or :class:`mmap.mmap` object containing the Workbook stream),
  and returns.

``on_demand=True`` and BIFF version < 5.0:
  A warning message is emitted,
  ``on_demand`` is recorded as ``False``, and the old process is followed.

``on_demand=True`` and BIFF version >= 5.0:
  :func:`~xlrd.open_workbook` loads global
  data and returns without releasing resources. At this stage, the only
  information available about sheets is :attr:`Book.nsheets` and
  :meth:`Book.sheet_names`.

:meth:`Book.sheet_by_name` and :meth:`Book.sheet_by_index` will load the
requested sheet if it is not already loaded.

:meth:`Book.sheets` will load all unloaded sheets.

The caller may save memory by calling
:meth:`Book.unload_sheet` when finished with the sheet.
This applies irrespective of the state of ``on_demand``.

The caller may re-load an unloaded sheet by calling :meth:`Book.sheet_by_name`
or :meth:`Book.sheet_by_index`, except if the required resources have been
released (which will
have happened automatically when ``on_demand`` is false). This is the only
case where an exception will be raised.

The caller may query the state of a sheet using :meth:`Book.sheet_loaded`.

:meth:`Book.release_resources` may used to save memory and close
any memory-mapped file before proceeding to examine already-loaded
sheets. Once resources are released, no further sheets can be loaded.

When using on-demand, it is advisable to ensure that
:meth:`Book.release_resources` is always called, even if an exception
is raised in your own code; otherwise if the input file has been
memory-mapped, the :class:`mmap.mmap` object will not be closed and you will
not be able to access the physical file until your Python process
terminates. This can be done by calling :meth:`Book.release_resources`
explicitly in the finally part of a try/finally block.

The Book object is also a context manager, so  you can wrap your code in a
``with`` statement that will make sure underlying resources are closed.

Recording provenance
--------------------

Every :class:`Book` keeps a :class:`~xlrd.provenance.ProvenanceLedger`,
available from :meth:`Book.provenance`, once its worksheet directory has been
parsed.  The ledger answers two questions that matter when several legacy
workbooks share a file name or a worksheet name: *where did these bytes come
from* and *how far did each request get*.

The source of the archive is recorded once as a
:class:`~xlrd.provenance.SourceOrigin`.  A workbook opened from a filesystem
path is marked ``kind='path'`` and records the absolute path; a workbook parsed
from ``file_contents`` is marked ``kind='bytes'`` with no path.  Both record
the SHA-256 digest and size of the original archive, and expose a stable
``origin_id`` of the form ``path!sha256:...`` or ``bytes!sha256:...``.  Two
same-named files therefore never share an origin identifier, even when their
worksheet names and indices overlap.

Each directory entry has a :class:`~xlrd.provenance.SheetReceipt` with one of
three statuses:

``LISTED``
  The entry is present in the workbook directory but no worksheet has been
  materialised for it yet (or its copy was later unloaded).

``LOADED``
  The entry was actually materialised from the source stream.  Reaching this
  status signs the receipt off; unloading only clears the separate ``loaded``
  flag and never downgrades the status.

``UNFULFILLED``
  A request named an index outside ``range(nsheets)`` or an unknown worksheet
  name.  This status is only written to the append-only request log; it is
  never written onto a directory receipt, so a failed request cannot replace an
  already signed-off record.

Both :meth:`Book.sheet_by_index` and :meth:`Book.sheet_by_name` append a
:class:`~xlrd.provenance.RequestRecord` carrying the entry point, the selector,
the directory position that actually delivered the result, the owning
``origin_id`` and whether the worksheet was already held.  A materialised
:class:`~xlrd.sheet.Sheet` also carries the delivering receipt on its
``provenance_receipt`` attribute, so the evidence travels with the business
data.  Use :meth:`ProvenanceLedger.as_evidence` for a plain, JSON-serialisable
snapshot.
