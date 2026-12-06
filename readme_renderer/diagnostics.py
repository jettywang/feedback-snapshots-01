# Copyright 2026 Donald Stufft
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Low-memory diagnostics for render warnings.

When many long documents are rendered in parallel (e.g. CI package
publishing), docutils can emit large warning bodies. CI only needs to
locate the format, the stage, and a confirmable source position for each
diagnostic, so holding the full text just to filter it is wasteful.

``CompactDiagnostics`` is a file-like stream that parses docutils warning
lines incrementally and forwards only bounded, single-line records to a
shared log. Its internal state stays bounded no matter how long the
warning bodies grow. Pass ``tee`` to also keep the full raw text for
internal debugging.
"""

import io
import re
from typing import IO, Protocol

_DIAGNOSTIC_RE = re.compile(
    r"^(?P<source>.*?):(?P<line>\d+): \((?P<level>[A-Z]+/\d+)\)"
)

#: Maximum number of characters kept per incoming line while scanning for
#: a diagnostic header. Longer warning bodies are truncated in place, so
#: memory stays bounded regardless of the input size.
MAX_LINE = 256


class WarningStream(Protocol):
    """Minimal file-like interface used for render diagnostics."""

    def write(self, text: str) -> int:
        ...

    def tell(self) -> int:
        ...

    def flush(self) -> None:
        ...


class CompactDiagnostics(io.TextIOBase):
    """File-like wrapper reducing docutils warnings to compact records.

    Each docutils diagnostic (``<source>:<line>: (LEVEL/N) body``) is
    forwarded to ``log`` as a single ``format stage source:line LEVEL/N``
    record; continuation lines of a long body are dropped once the
    location has been reported. Lines that are not docutils diagnostics
    (such as our own fallback message) are forwarded truncated to
    ``max_line`` so they stay visible in the shared log.

    With ``log=None`` everything is discarded and only the byte count is
    tracked, which is enough for callers that merely filter on whether
    anything was written. Pass ``tee`` to mirror the full raw text to an
    additional stream for internal debugging.
    """

    def __init__(
        self,
        log: IO[str] | None = None,
        *,
        fmt: str = "rst",
        stage: str = "render",
        tee: IO[str] | None = None,
        max_line: int = MAX_LINE,
    ) -> None:
        self._log = log
        self._fmt = fmt
        self._stage = stage
        self._tee = tee
        self._max_line = max_line
        self._pending = ""
        self._consumed = 0
        self._in_diagnostic = False
        super().__init__()

    @property
    def pending(self) -> str:
        """The buffered partial line, bounded by ``max_line``."""
        return self._pending

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        if self._tee is not None:
            self._tee.write(text)
        self._consumed += len(text)
        *complete, partial = text.split("\n")
        for line in complete:
            self._emit((self._pending + line)[: self._max_line])
            self._pending = ""
        self._pending = (self._pending + partial)[: self._max_line]
        return len(text)

    def _emit(self, line: str) -> None:
        if self._log is None:
            return
        match = _DIAGNOSTIC_RE.match(line)
        if match:
            self._in_diagnostic = True
            record = (
                f"{self._fmt} {self._stage} "
                f"{match['source']}:{match['line']} {match['level']}"
            )
        elif self._in_diagnostic:
            # Continuation of a long body whose location was reported.
            return
        else:
            record = f"{self._fmt} {self._stage} - {line}"
        self._log.write(record + "\n")

    def tell(self) -> int:
        return self._consumed

    def flush(self) -> None:
        if self._pending:
            self._emit(self._pending)
            self._pending = ""
        if self._log is not None:
            self._log.flush()
        if self._tee is not None:
            self._tee.flush()
