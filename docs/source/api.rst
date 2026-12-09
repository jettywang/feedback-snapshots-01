hyperframe API
==============

This document provides the hyperframe API.

All frame classes are subclasses of :class:`Frame <hyperframe.frame.Frame>`,
and provide the methods and attributes defined there. Additionally, some frames
use the :class:`Priority <hyperframe.frame.Priority>` and
:class:`Padding <hyperframe.frame.Padding>` mixins, and make the methods and
attributes defined on *those* mixins available as well.

Rather than clutter up the documentation repeatedly documenting those methods
and objects, we explicitly show the inheritance hierarchy of the frames: don't
forget to consult the parent classes before deciding if a method or attribute
you need is not present!

.. autoclass:: hyperframe.frame.Frame
   :members:

.. autoclass:: hyperframe.frame.Padding
   :members:

.. autoclass:: hyperframe.frame.Priority
   :members:

.. autoclass:: hyperframe.frame.DataFrame
   :show-inheritance:
   :members:

.. autoclass:: hyperframe.frame.PriorityFrame
   :show-inheritance:
   :members:

.. autoclass:: hyperframe.frame.RstStreamFrame
   :show-inheritance:
   :members:

.. autoclass:: hyperframe.frame.SettingsFrame
   :show-inheritance:
   :members:

.. autoclass:: hyperframe.frame.PushPromiseFrame
   :show-inheritance:
   :members:

.. autoclass:: hyperframe.frame.PingFrame
   :show-inheritance:
   :members:

.. autoclass:: hyperframe.frame.GoAwayFrame
   :show-inheritance:
   :members:

.. autoclass:: hyperframe.frame.WindowUpdateFrame
   :show-inheritance:
   :members:

.. autoclass:: hyperframe.frame.HeadersFrame
   :show-inheritance:
   :members:

.. autoclass:: hyperframe.frame.ContinuationFrame
   :show-inheritance:
   :members:

.. autoclass:: hyperframe.frame.ExtensionFrame
   :show-inheritance:
   :members:

.. autodata:: hyperframe.frame.FRAMES

Recordings and extension-frame preservation
-------------------------------------------

The :mod:`hyperframe.recording` module provides a streaming toolkit for
storing and re-reading protocol recordings that contain several independent
HTTP/2 sessions and unknown extension frames.

A recording container places an explicit length-prefixed boundary around
every session (``HF2REC01`` header followed by ``HFS1`` magic + ``uint32``
payload length + concatenated frames).  A source without that header is
treated as one raw frame stream.  The walker only delivers complete frames:
the length declared in each nine-byte header must be fully present, and a
short header or body raises :class:`~hyperframe.exceptions.TruncatedFrameError`
with the exact failure boundary.  A damaged session is stopped at its outer
boundary and later sessions are still reported and copied in original
order.  Copying transfers every wire byte verbatim (headers are copied as
bytes, never re-serialized), so unknown extensions -- including zero-length
bodies -- survive a store/read round trip byte-for-byte.  All I/O is chunked
(64 KiB), so a 16 MiB recording uses well under 8 MiB of extra RSS.

The command line is available as ``python -m hyperframe.recording`` with the
``pack``, ``inspect``, ``copy`` and ``verify`` subcommands; ``inspect`` and
``copy`` print per-frame boundaries and a round-trip summary (``--format
jsonl`` emits machine-readable events).

.. automodule:: hyperframe.recording
   :members:
   :exclude-members: main

Exceptions
----------

.. autoclass:: hyperframe.exceptions.HyperframeError
   :members:

.. autoclass:: hyperframe.exceptions.UnknownFrameError
   :members:

.. autoclass:: hyperframe.exceptions.InvalidPaddingError
   :members:

.. autoclass:: hyperframe.exceptions.InvalidFrameError
   :members:

.. autoclass:: hyperframe.exceptions.InvalidDataError
   :members:

.. autoclass:: hyperframe.exceptions.RecordingError
   :members:

.. autoclass:: hyperframe.exceptions.TruncatedFrameError
   :members:

.. autoclass:: hyperframe.exceptions.RecordingFormatError
   :members:
