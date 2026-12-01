from __future__ import annotations

import contextlib
import logging
import sys
import typing as _t
from collections.abc import Iterator

import click

from .utils import redact_urls_in_text

# Initialise the builtin logging module for other component using it.
# Ex: pip
logging.basicConfig()


class UrlCredentialRedactionFilter(logging.Filter):
    """
    Redact credentials and private query parameters of URLs found in log
    records, so that e.g. pip's own messages don't leak them to the console
    or log files.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover
            return True
        redacted = redact_urls_in_text(message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


def install_url_redaction_filter() -> None:
    """
    Attach :class:`UrlCredentialRedactionFilter` to every root logger
    handler. Must be (re-)applied after pip reconfigures logging, since
    pip's ``setup_logging`` replaces the root handlers.
    """
    for handler in logging.getLogger().handlers:
        if not any(
            isinstance(filter_, UrlCredentialRedactionFilter)
            for filter_ in handler.filters
        ):
            handler.addFilter(UrlCredentialRedactionFilter())


class LogContext:
    stream = sys.stderr

    def __init__(self, verbosity: int = 0, indent_width: int = 2):
        self.verbosity = self._initial_verbosity = verbosity
        self.current_indent = self._initial_indent = 0
        self._indent_width = self._initial_indent_width = indent_width

    def log(self, message: str, *args: _t.Any, **kwargs: _t.Any) -> None:
        kwargs.setdefault("err", True)
        prefix = " " * self.current_indent
        click.secho(prefix + message, *args, **kwargs)

    def debug(self, message: str, *args: _t.Any, **kwargs: _t.Any) -> None:
        if self.verbosity >= 1:
            self.log(message, *args, **kwargs)

    def info(self, message: str, *args: _t.Any, **kwargs: _t.Any) -> None:
        if self.verbosity >= 0:
            self.log(message, *args, **kwargs)

    def warning(self, message: str, *args: _t.Any, **kwargs: _t.Any) -> None:
        kwargs.setdefault("fg", "yellow")
        self.log(message, *args, **kwargs)

    def error(self, message: str, *args: _t.Any, **kwargs: _t.Any) -> None:
        kwargs.setdefault("fg", "red")
        self.log(message, *args, **kwargs)

    def _indent(self) -> None:
        self.current_indent += self._indent_width

    def _dedent(self) -> None:
        self.current_indent -= self._indent_width

    @contextlib.contextmanager
    def indentation(self) -> Iterator[None]:
        """
        Increase indentation.
        """
        self._indent()
        try:
            yield
        finally:
            self._dedent()

    def reset(self) -> None:
        """Reset logger to initial state."""
        self.verbosity = self._initial_verbosity
        self.current_indent = self._initial_indent
        self._indent_width = self._initial_indent_width


log = LogContext()
