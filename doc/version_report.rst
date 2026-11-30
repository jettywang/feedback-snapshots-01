:mod:`macholib.version_report` --- Version declarations
========================================================

.. module:: macholib.version_report
   :synopsis: Read-only reporting of Mach-O platform and minimum versions

This module reports the platform and minimum system version declared by
a Mach-O file.  It is read-only: the file is parsed with
:class:`macholib.MachO.MachO` and no structures are written back.

Both command families are reported:

* ``LC_BUILD_VERSION`` (macOS 11 and later) records a platform, a
  minimum OS version, an SDK version and zero or more build tool
  versions.
* ``LC_VERSION_MIN_MACOSX``, ``LC_VERSION_MIN_IPHONEOS``,
  ``LC_VERSION_MIN_TVOS`` and ``LC_VERSION_MIN_WATCHOS`` record a
  minimum version and an SDK version for one of the older platforms.

A single slice can contain both forms.  The report keeps each
declaration rather than replacing one with the other.

.. function:: report(path)

   Return a report for the Mach-O file at *path*.

   The result is a dict with ``path`` and ``slices``.  Each slice has
   the fields of its header, a ``status``, the retained
   ``declarations``, a per-field ``summary`` and any ``conflicts``.

   The ``status`` is one of ``build-version-only``,
   ``version-min-only``, ``confirmed-same`` (both forms present and
   equal), ``conflict`` or ``no-declaration``.

   A conflict lists the disagreeing field.  A disagreement about the
   minimum system version is routed to ``device-compatibility-check``;
   a disagreement about the platform or SDK is routed to
   ``release-engineer-explanation``, because those change what the
   reviewer is looking at and cannot be settled by running the binary
   on a device.

.. function:: format_report(report_data)

   Render the result of :func:`report` as stable line-oriented text.

.. function:: decode_version(value)

   Decode a packed ``xxxx.yy.zz`` version into ``"X.Y.Z"``.
