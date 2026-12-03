"""
Output formatters are called "reporters" because they take the result of validation
and report it back to the user.
"""

from __future__ import annotations

import abc
import json
import textwrap
import typing as t

import click
import jsonschema

from .disclosure import (
    Disclosure,
    SharedError,
    disclose_error,
    disclose_parse_error,
    disclose_validation_error,
)
from .parsers import ParseError
from .result import CheckResult
from .utils import iter_validation_error


class Reporter(abc.ABC):
    def __init__(self, *, verbosity: int, **kwargs: t.Any) -> None:
        self.verbosity = verbosity
        super().__init__(**kwargs)

    @abc.abstractmethod
    def report_success(self, result: CheckResult) -> None:
        raise NotImplementedError

    @abc.abstractmethod
    def report_errors(self, result: CheckResult) -> None:
        raise NotImplementedError

    def report_result(self, result: CheckResult) -> None:
        if result.success:
            self.report_success(result)
        else:
            self.report_errors(result)


class TextReporter(Reporter):
    def __init__(
        self,
        *,
        verbosity: int,
        stream: t.TextIO | None = None,  # default stream is stdout (None)
        disclosure: Disclosure | None = None,
        show_rule: bool = False,
    ) -> None:
        super().__init__(verbosity=verbosity)
        self.stream = stream
        self.disclosure = disclosure or Disclosure()
        self.show_rule = show_rule

    def _echo(self, s: str, *, indent: int = 0) -> None:
        click.echo(" " * indent + s, file=self.stream)

    def report_success(self, result: CheckResult) -> None:
        if self.verbosity < 1:
            return
        ok = click.style("ok", fg="green")
        self._echo(f"{ok} -- validation done")
        if self.verbosity > 2:
            self._echo("The following files were checked:")
            for filename in result.successes:
                self._echo(f"  {filename}")

    def _format_shared_error(
        self,
        shared: SharedError,
        *,
        filename: str | None = None,
        include_rule: bool | None = None,
    ) -> str:
        error_loc = shared.path
        if filename:
            error_loc = f"{filename}::{error_loc}"
        error_loc = click.style(error_loc, fg="yellow")
        show_rule = self.show_rule if include_rule is None else include_rule
        suffix = ""
        if show_rule:
            suffix = f" [{shared.rule} @ {shared.schema_path}]"
            if shared.redacted:
                suffix += " [restricted]"
        return f"{error_loc}: {shared.message}{suffix}"

    def _format_validation_error_message(
        self,
        err: jsonschema.ValidationError,
        filename: str | None = None,
    ) -> str:
        shared = disclose_error(err, self.disclosure)
        return self._format_shared_error(shared, filename=filename, include_rule=False)

    def _show_validation_error(
        self,
        filename: str,
        err: jsonschema.ValidationError,
    ) -> None:
        shared = disclose_validation_error(filename, err, disclosure=self.disclosure)
        self._echo(
            self._format_shared_error(shared.error, filename=filename),
            indent=2,
        )
        if shared.has_sub_errors:
            self._echo("Underlying errors caused this.", indent=2)
            self._echo("")
            self._echo("Best Match:", indent=2)
            assert shared.best_match is not None
            self._echo(self._format_shared_error(shared.best_match), indent=4)

            if (
                shared.best_deep_match is not None
                and shared.best_deep_match != shared.best_match
            ):
                self._echo("Best Deep Match:", indent=2)
                self._echo(self._format_shared_error(shared.best_deep_match), indent=4)

            if self.verbosity > 1:
                self._echo("All Errors:", indent=2)
                for sub in shared.sub_errors:
                    self._echo(self._format_shared_error(sub), indent=4)
            else:
                num_other_errors = len(shared.sub_errors) - 1
                if (
                    shared.best_deep_match is not None
                    and shared.best_deep_match != shared.best_match
                ):
                    num_other_errors -= 1
                if num_other_errors > 0:
                    self._echo("")
                    self._echo(
                        f"{click.style(str(num_other_errors), fg='yellow')} other "
                        "errors were produced. "
                        "Use '--verbose' to see all errors.",
                        indent=2,
                    )

    def _show_parse_error(self, filename: str, err: ParseError) -> None:
        shared = disclose_parse_error(filename, err)
        header = f"{shared.message} [rule={shared.rule}]"
        if shared.location:
            header += f" [at {shared.location}]"
        if shared.redacted:
            header += " [restricted]"
        self._echo(header, indent=2)
        self._echo(textwrap.indent(shared.detail, "    "))

    def report_errors(self, result: CheckResult) -> None:
        if self.verbosity < 1:
            return
        if result.parse_errors:
            self._echo("Several files failed to parse.")
            for filename, errors in result.parse_errors.items():
                for err in errors:
                    self._show_parse_error(filename, err)
        if result.validation_errors:
            self._echo("Schema validation errors were encountered.")
            for filename, parse_errors in result.validation_errors.items():
                for parse_err in parse_errors:
                    self._show_validation_error(filename, parse_err)


class JsonReporter(Reporter):
    def __init__(
        self,
        *,
        verbosity: int,
        pretty: bool = True,
        disclosure: Disclosure | None = None,
    ) -> None:
        super().__init__(verbosity=verbosity)
        # default to pretty output, can add a switch to disable this in the future
        self.pretty = pretty
        self.disclosure = disclosure or Disclosure()

    def _dump(self, data: t.Any) -> None:
        if self.pretty:
            click.echo(json.dumps(data, indent=2, separators=(",", ": ")))
        else:
            click.echo(json.dumps(data, separators=(",", ":")))

    def report_success(self, result: CheckResult) -> None:
        report_obj: dict[str, t.Any] = {"status": "ok"}
        if self.verbosity > 0:
            report_obj["errors"] = []
        if self.verbosity > 1:
            report_obj["checked_paths"] = list(result.successes)
        self._dump(report_obj)

    def _dump_shared_error(self, shared: SharedError) -> dict[str, t.Any]:
        item: dict[str, t.Any] = {
            "path": shared.path,
            "rule": shared.rule,
            "schema_path": shared.schema_path,
            "message": shared.message,
            "redacted": shared.redacted,
        }
        return item

    def _dump_error_map(
        self,
        error_map: dict[str, list[jsonschema.ValidationError]],
    ) -> t.Iterator[dict[str, t.Any]]:
        for filename, errors in error_map.items():
            for err in errors:
                shared = disclose_validation_error(
                    filename, err, disclosure=self.disclosure
                )
                item: dict[str, t.Any] = {
                    "filename": filename,
                    "path": shared.error.path,
                    "rule": shared.error.rule,
                    "schema_path": shared.error.schema_path,
                    "message": shared.error.message,
                    "redacted": shared.error.redacted,
                    "has_sub_errors": shared.has_sub_errors,
                }
                if shared.has_sub_errors:
                    assert shared.best_match is not None
                    item["best_match"] = self._dump_shared_error(shared.best_match)
                    if shared.best_deep_match is not None:
                        item["best_deep_match"] = self._dump_shared_error(
                            shared.best_deep_match
                        )
                    item["num_sub_errors"] = shared.num_sub_errors
                    if self.verbosity > 1:
                        item["sub_errors"] = [
                            self._dump_shared_error(sub) for sub in shared.sub_errors
                        ]

                yield item

    def _dump_parse_errors(
        self,
        error_map: dict[str, list[ParseError]],
    ) -> t.Iterator[dict[str, t.Any]]:
        for filename, errors in error_map.items():
            for err in errors:
                shared = disclose_parse_error(filename, err, self.disclosure)
                item: dict[str, t.Any] = {
                    "filename": shared.filename,
                    "message": shared.message,
                    "rule": shared.rule,
                    "detail": shared.detail,
                    "redacted": shared.redacted,
                }
                if shared.location is not None:
                    item["location"] = shared.location
                yield item

    def report_errors(self, result: CheckResult) -> None:
        report_obj: dict[str, t.Any] = {"status": "fail"}
        if self.verbosity > 1:
            report_obj["successes"] = list(result.successes)
        if self.verbosity > 0:
            report_obj["errors"] = list(self._dump_error_map(result.validation_errors))
            report_obj["parse_errors"] = list(
                self._dump_parse_errors(result.parse_errors)
            )
        self._dump(report_obj)


REPORTER_BY_NAME: dict[str, type[Reporter]] = {
    "text": TextReporter,
    "json": JsonReporter,
}


def _deep_match_relevance(error: jsonschema.ValidationError) -> tuple[bool | int, ...]:
    validator = error.validator
    return (
        validator not in ("anyOf", "oneOf"),
        len(error.absolute_path),
        -len(error.path),
    )


def find_best_deep_match(
    errors: jsonschema.ValidationError,
) -> jsonschema.ValidationError:
    return max(iter_validation_error(errors), key=_deep_match_relevance)
