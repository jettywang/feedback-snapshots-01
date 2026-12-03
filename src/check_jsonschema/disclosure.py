"""
Shared disclosure rules for check-jsonschema error output.

The text reporter and the JSON reporter both consume the views built here.
That keeps a single rule and a single location for every shared error, in both
formats.  The original ``jsonschema.ValidationError`` objects (and the original
parse exceptions) stay in ``CheckResult``; nothing in this module mutates them,
so internal diagnostics can still walk the complete tree.
"""

from __future__ import annotations

import dataclasses
import json
import re
import typing as t

import jsonschema

from .parsers import ParseError
from .utils import iter_validation_error

REDACTED = "<redacted>"

DISCLOSURE_KEYWORD = "writeOnly"

JSONPathPart: t.TypeAlias = str | int

_NOT_FOUND: t.Any = object()


def _value_at(
    value: t.Any,
    base: tuple[JSONPathPart, ...],
    path: tuple[JSONPathPart, ...],
) -> t.Any:
    if path[: len(base)] != base:
        return _NOT_FOUND
    current = value
    try:
        for part in path[len(base) :]:
            current = current[part]
    except (KeyError, IndexError, TypeError):
        return _NOT_FOUND
    return current


def _is_set(value: t.Any) -> bool:
    return not (type(value).__name__ == "Unset" or repr(value) == "<unset>")


def _path_string(parts: t.Iterable[JSONPathPart], *, start: str = "$") -> str:
    path = start
    for elem in parts:
        if isinstance(elem, int):
            path += f"[{elem}]"
        elif str(elem).isidentifier():
            path += f".{elem}"
        else:
            escaped = str(elem).replace("\\", "\\\\").replace("'", "\\'")
            path += f"['{escaped}']"
    return path


def rule_name(err: jsonschema.ValidationError) -> str:
    """The rule (schema keyword) responsible for an error."""
    validator = err.validator
    if isinstance(validator, str):
        return validator
    if validator is None:
        return "false-schema"
    return str(validator)


def schema_path_string(err: jsonschema.ValidationError) -> str:
    """The position of the rule inside the schema."""
    return _path_string(err.absolute_schema_path)


class Disclosure:
    """
    Decide which instance values may be copied into shared output.

    The policy is schema driven: a field whose schema fragment carries
    ``writeOnly: true`` is restricted, together with its whole subtree.  The
    location and the rule are copied for every error, whether or not a value is
    hidden.
    """

    def __init__(self, *, keyword: str = DISCLOSURE_KEYWORD) -> None:
        self.keyword = keyword

    def is_restricted_schema(self, schema: t.Any) -> bool:
        return isinstance(schema, dict) and bool(schema.get(self.keyword))

    def restricted_paths(
        self, err: jsonschema.ValidationError
    ) -> set[tuple[JSONPathPart, ...]]:
        paths: set[tuple[JSONPathPart, ...]] = set()

        seen: set[int] = set()
        for item in (err, *iter_validation_error(err)):
            for node in (item, *_error_ancestors(item)):
                if id(node) in seen:
                    continue
                seen.add(id(node))
                if _is_set(node.instance):
                    self._scan_schema(
                        node.schema,
                        node.instance,
                        tuple(node.absolute_path),
                        paths,
                        depth=0,
                    )
        return paths

    def message_for(
        self,
        err: jsonschema.ValidationError,
        restricted: set[tuple[JSONPathPart, ...]] | None = None,
    ) -> str:
        message = err.message
        if not _is_set(err.instance):
            return message

        if restricted is None:
            restricted = self.restricted_paths(err)

        error_path = tuple(err.absolute_path)
        redacted = self._redact_value(err.instance, error_path, restricted, depth=0)
        if repr(redacted) != repr(err.instance):
            original_repr = repr(err.instance)
            if original_repr in message:
                return message.replace(original_repr, repr(redacted))

        # A scalar at (or below) a restricted path: the message normally embeds
        # exactly this value, so replace its representation.
        if _is_restricted(error_path, restricted):
            value_repr = repr(err.instance)
            if value_repr in message:
                return message.replace(value_repr, repr(REDACTED))

        # Some keywords (notably ``additionalProperties``) quote a nested key
        # or fragment instead of the whole instance.  Remove every restricted
        # value representation which the message still contains.
        for path in restricted:
            leaf = _value_at(err.instance, error_path, path)
            if leaf is _NOT_FOUND:
                continue
            leaf_repr = repr(leaf)
            if leaf_repr and leaf_repr in message:
                message = message.replace(leaf_repr, repr(REDACTED))
        return message

    def is_redacted(
        self,
        err: jsonschema.ValidationError,
        restricted: set[tuple[JSONPathPart, ...]] | None = None,
    ) -> bool:
        return self.message_for(err, restricted) != err.message

    def _scan_schema(
        self,
        schema: t.Any,
        value: t.Any,
        path: tuple[JSONPathPart, ...],
        paths: set[tuple[JSONPathPart, ...]],
        *,
        depth: int,
    ) -> None:
        if not isinstance(schema, dict) or depth > 32:
            return
        if self.is_restricted_schema(schema):
            paths.add(path)
            return

        if isinstance(value, dict):
            properties = schema.get("properties")
            if isinstance(properties, dict):
                for key, subschema in properties.items():
                    if key in value:
                        self._scan_schema(
                            subschema,
                            value[key],
                            path + (key,),
                            paths,
                            depth=depth + 1,
                        )
            additional = schema.get("additionalProperties")
            if isinstance(additional, dict):
                for key, item in value.items():
                    if not isinstance(properties, dict) or key not in properties:
                        self._scan_schema(
                            additional,
                            item,
                            path + (key,),
                            paths,
                            depth=depth + 1,
                        )

        elif isinstance(value, list):
            prefix = schema.get("prefixItems")
            if isinstance(prefix, list):
                for index, subschema in enumerate(prefix):
                    if index < len(value):
                        self._scan_schema(
                            subschema,
                            value[index],
                            path + (index,),
                            paths,
                            depth=depth + 1,
                        )
            items = schema.get("items")
            if isinstance(items, dict):
                start = len(prefix) if isinstance(prefix, list) else 0
                for index in range(start, len(value)):
                    self._scan_schema(
                        items,
                        value[index],
                        path + (index,),
                        paths,
                        depth=depth + 1,
                    )

        # Combination keywords apply to the same instance position.  Scan all
        # branches so a restricted field in a passing branch is still noticed.
        for keyword in ("anyOf", "oneOf", "allOf"):
            branches = schema.get(keyword)
            if isinstance(branches, list):
                for subschema in branches:
                    self._scan_schema(subschema, value, path, paths, depth=depth + 1)
        for keyword in ("not", "if", "then", "else"):
            subschema = schema.get(keyword)
            if isinstance(subschema, dict):
                self._scan_schema(subschema, value, path, paths, depth=depth + 1)
        dependent = schema.get("dependencies")
        if isinstance(dependent, dict):
            for key, subschema in dependent.items():
                if (
                    isinstance(value, dict)
                    and key in value
                    and isinstance(subschema, dict)
                ):
                    self._scan_schema(subschema, value, path, paths, depth=depth + 1)

    def _redact_value(
        self,
        value: t.Any,
        path: tuple[JSONPathPart, ...],
        restricted: set[tuple[JSONPathPart, ...]],
        *,
        depth: int,
    ) -> t.Any:
        if _is_restricted(path, restricted):
            return REDACTED
        if depth > 64:
            return value
        if isinstance(value, dict):
            return {
                key: self._redact_value(
                    item, path + (key,), restricted, depth=depth + 1
                )
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [
                self._redact_value(item, path + (index,), restricted, depth=depth + 1)
                for index, item in enumerate(value)
            ]
        return value


def _error_ancestors(
    err: jsonschema.ValidationError,
) -> t.Iterator[jsonschema.ValidationError]:
    parent = err.parent
    while parent is not None:
        yield parent
        parent = parent.parent


def _is_restricted(
    path: tuple[JSONPathPart, ...],
    restricted: set[tuple[JSONPathPart, ...]],
) -> bool:
    return any(
        len(prefix) <= len(path) and path[: len(prefix)] == prefix
        for prefix in restricted
    )


@dataclasses.dataclass(frozen=True)
class SharedError:
    """One error, safe for shared output."""

    path: str
    rule: str
    schema_path: str
    message: str
    redacted: bool

    @property
    def json_path(self) -> str:
        # compatibility with the text formatting helpers
        return self.path


@dataclasses.dataclass(frozen=True)
class SharedValidationError:
    filename: str
    error: SharedError
    sub_errors: tuple[SharedError, ...]
    best_match: SharedError | None = None
    best_deep_match: SharedError | None = None

    @property
    def has_sub_errors(self) -> bool:
        return bool(self.sub_errors)

    @property
    def num_sub_errors(self) -> int:
        # Historical JSON shape: the immediate parent is not counted.
        return max(len(self.sub_errors) - 1, 0)

    @property
    def path(self) -> str:
        return self.error.path

    @property
    def json_path(self) -> str:
        return self.error.path

    @property
    def message(self) -> str:
        return self.error.message

    @property
    def rule(self) -> str:
        return self.error.rule

    @property
    def schema_path(self) -> str:
        return self.error.schema_path

    @property
    def redacted(self) -> bool:
        return self.error.redacted


def disclose_error(
    err: jsonschema.ValidationError,
    disclosure: Disclosure | None = None,
    *,
    restricted: set[tuple[JSONPathPart, ...]] | None = None,
) -> SharedError:
    disclosure = disclosure or Disclosure()
    message = disclosure.message_for(err, restricted)
    return SharedError(
        path=err.json_path,
        rule=rule_name(err),
        schema_path=schema_path_string(err),
        message=message,
        redacted=message != err.message,
    )


def _describe_best_matches(
    err: jsonschema.ValidationError,
    disclosure: Disclosure,
    restricted: set[tuple[JSONPathPart, ...]],
) -> tuple[SharedError | None, SharedError | None]:
    # The ranking heuristics look at the raw error tree; only presentation is
    # disclosed.  They are recomputed on the original objects, never on the view.
    from .reporter import find_best_deep_match

    best_match = disclose_error(
        jsonschema.exceptions.best_match(err.context),
        disclosure,
        restricted=restricted,
    )
    best_deep = find_best_deep_match(err)
    best_deep_match = disclose_error(best_deep, disclosure, restricted=restricted)
    return best_match, best_deep_match


def disclose_validation_error(
    filename: str,
    err: jsonschema.ValidationError,
    *,
    disclosure: Disclosure | None = None,
) -> SharedValidationError:
    disclosure = disclosure or Disclosure()
    restricted = disclosure.restricted_paths(err)
    sub_errors = tuple(
        disclose_error(suberr, disclosure, restricted=restricted)
        for suberr in iter_validation_error(err)
    )
    best_match = best_deep_match = None
    if err.context:
        best_match, best_deep_match = _describe_best_matches(
            err, disclosure, restricted
        )
    return SharedValidationError(
        filename=filename,
        error=disclose_error(err, disclosure, restricted=restricted),
        sub_errors=sub_errors,
        best_match=best_match,
        best_deep_match=best_deep_match,
    )


@dataclasses.dataclass(frozen=True)
class SharedParseError:
    """A parse interruption, safe for shared output."""

    filename: str
    message: str
    rule: str
    location: str | None
    detail: str
    redacted: bool

    def display(self) -> str:
        if self.location:
            return f"{self.message}\n  at {self.location}\n  {self.detail}"
        return f"{self.message}\n  {self.detail}"


def _cause_of(err: BaseException) -> BaseException | None:
    return err.__cause__


def _sanitize_cause(cause: BaseException) -> tuple[str, str | None]:
    """Return a source-free summary and a human-readable location."""
    if hasattr(cause, "problem_mark") or hasattr(cause, "context_mark"):
        problem = getattr(cause, "problem", None)
        context = getattr(cause, "context", None)
        mark = getattr(cause, "problem_mark", None) or getattr(
            cause, "context_mark", None
        )
        pieces: list[str] = []
        if context:
            pieces.append(str(context))
        if problem:
            pieces.append(str(problem))
        text = ": ".join(pieces) if pieces else cause.__class__.__name__
        location = None
        if mark is not None:
            line = getattr(mark, "line", None)
            column = getattr(mark, "column", None)
            if line is not None and column is not None:
                location = f"line {line + 1}, column {column + 1}"
                text = f"{text} ({location})"
        return text, location

    if isinstance(cause, json.JSONDecodeError):
        # str() includes the position and excludes the source document.  Keep
        # the message but strip an attached document excerpt, if any.
        text_line = str(cause).strip().splitlines()
        summary = text_line[0] if text_line else "invalid JSON"
        return summary, f"line {cause.lineno}, column {cause.colno}"

    # Keep only structured location/kind information.  Generic parser
    # exceptions are reduced to their first line so an embedded source snippet
    # cannot travel through shared output.  A trailing "(at line X, column Y)"
    # is turned into a separate location.
    text_lines = str(cause).strip().splitlines()
    first = text_lines[0] if text_lines else cause.__class__.__name__
    location = None
    marker = re.search(r"line\s+(\d+),?\s+column\s+(\d+)", first, flags=re.IGNORECASE)
    if marker:
        location = f"line {marker.group(1)}, column {marker.group(2)}"
    return first, location


def disclose_parse_error(
    filename: str, err: ParseError, disclosure: Disclosure | None = None
) -> SharedParseError:
    del disclosure  # parse failures happen before a schema is applied
    cause = _cause_of(err)
    if cause is None:
        return SharedParseError(
            filename=filename,
            message=str(err),
            rule="parse",
            location=None,
            detail=err.__class__.__name__,
            redacted=True,
        )

    summary, location = _sanitize_cause(cause)
    detail = f"{cause.__class__.__name__}: {summary}"
    rule = _parser_name(cause)
    return SharedParseError(
        filename=filename,
        message=str(err),
        rule=rule,
        location=location,
        detail=detail,
        redacted=False,
    )


def _parser_name(cause: BaseException) -> str:
    module = cause.__class__.__module__
    if module.startswith("json"):
        return "json"
    if "yaml" in module or "ruamel" in module:
        return "yaml"
    if "toml" in module:
        return "toml"
    return "parse"


def raw_error_tree(err: jsonschema.ValidationError) -> dict[str, t.Any]:
    """The complete tree, for approved internal diagnostics only."""
    return {
        "path": err.json_path,
        "rule": rule_name(err),
        "schema_path": schema_path_string(err),
        "message": err.message,
        "instance": err.instance,
        "schema": err.schema,
        "context": [raw_error_tree(suberr) for suberr in err.context],
    }


def raw_parse_error(err: ParseError) -> dict[str, t.Any]:
    cause = _cause_of(err)
    return {
        "message": str(err),
        "error_type": err.__class__.__name__,
        "cause_type": cause.__class__.__name__ if cause else None,
        "cause_message": str(cause) if cause else None,
    }
