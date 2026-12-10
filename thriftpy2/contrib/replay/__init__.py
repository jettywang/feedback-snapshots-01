"""Offline replay and business classification for captured Thrift binary calls.

The package turns recorded multiplexed Thrift traffic into a truthful
business report without the original IDL or the live registry. It keeps three
questions strictly separate:

1. Was the message structurally complete (full header *and* body)?
2. Which service/method/sequence id does the wire identity claim?
3. Is that service still in the registered set?

A complete call to a service that is no longer registered is classified
:data:`ReplayStatus.RETIRED` and retained in a queryable
:class:`RetiredHistory`. A capture whose body is missing is classified
:data:`ReplayStatus.TRUNCATED` with a dedicated
:class:`TruncatedMessageError` carrying the exact byte location and the
recovered header identity; a structurally invalid capture is
:data:`ReplayStatus.MALFORMED`. A valid service name never promotes an
incomplete body to healthy or retired.

The default :func:`classify_stream` engine is a position-tracked wire scanner
whose result is invariant to read chunking; ``engine="protocol"`` replays the
same bytes through thriftpy2's own ``TBinaryProtocol`` entry as a cross-check.

Example
-------
::

    from thriftpy2.contrib.replay import classify_stream

    report = classify_stream(capture_bytes, {"pricing", "order_live"})
    report.summary()
    # {'healthy': 12, 'retired': 1, 'truncated': 1, 'malformed': 0}
    report.retired_history.find(service="order_old", seqid=7)
    report.truncated[0].error.offset  # exact byte where the tail ran out

The command line reports a capture file as JSON:
``python -m thriftpy2.contrib.replay capture.bin --active pricing,order_live``.
"""

from __future__ import annotations

from .errors import (
    MalformedMessageError,
    ReplayError,
    TruncatedMessageError,
)
from .model import (
    MessageHeader,
    ParsedMessage,
    coerce_registry,
    split_service_method,
)
from .protocol_entry import (
    CaptureTransport,
    iter_stream_via_protocol,
    parse_message_with_protocol,
)
from .report import (
    ErrorLocation,
    ReplayRecord,
    ReplayReport,
    ReplayStatus,
    RetiredHistory,
    classify_chunks,
    classify_message,
    classify_stream,
    replay_batch,
)
from .wire import (
    DEFAULT_MAX_DEPTH,
    iter_stream,
    parse_message,
    parse_stream,
)

__version__ = "1.0.0"

__all__ = [
    "DEFAULT_MAX_DEPTH",
    "CaptureTransport",
    "ErrorLocation",
    "MalformedMessageError",
    "MessageHeader",
    "ParsedMessage",
    "ReplayError",
    "ReplayRecord",
    "ReplayReport",
    "ReplayStatus",
    "RetiredHistory",
    "TruncatedMessageError",
    "classify_chunks",
    "classify_message",
    "classify_stream",
    "coerce_registry",
    "iter_stream",
    "iter_stream_via_protocol",
    "parse_message",
    "parse_message_with_protocol",
    "parse_stream",
    "replay_batch",
    "split_service_method",
]
