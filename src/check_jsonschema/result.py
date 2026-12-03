from __future__ import annotations

import dataclasses
import pathlib
import typing as t

import jsonschema

from .parsers import ParseError


@dataclasses.dataclass(frozen=True)
class ReferenceProvenance:
    """The bytes, dialect, and cache origin used for one remote reference."""

    content: bytes
    origin: str
    dialect: str | None


@dataclasses.dataclass(frozen=True)
class ValidationProvenance:
    """The schema bytes and dialect actually used to check a given file.

    ``schema_content`` and ``references`` are the exact content selected by the
    schema load for this run, together with the cache origin of each document.
    This lets a caller confirm which generation of the schema was validated
    against.
    """

    schema_uri: str
    schema_content: bytes
    dialect: str | None
    schema_origin: str
    references: dict[str, ReferenceProvenance] = dataclasses.field(
        default_factory=dict
    )
    cache_policy: str = ""
    fallback_used: bool = False


class CheckResult:
    def __init__(self) -> None:
        self.validation_errors: dict[str, list[jsonschema.ValidationError]] = {}
        self.parse_errors: dict[str, list[ParseError]] = {}
        self.successes: list[str] = []
        self.provenance: dict[str, ValidationProvenance] = {}

    @property
    def success(self) -> bool:
        return not (bool(self.parse_errors) or bool(self.validation_errors))

    def record_validation_success(self, path: pathlib.Path | str) -> None:
        self.successes.append(str(path))

    def record_validation_error(
        self, path: pathlib.Path | str, err: jsonschema.ValidationError
    ) -> None:
        filename = str(path)
        if filename not in self.validation_errors:
            self.validation_errors[filename] = []
        self.validation_errors[filename].append(err)

    def record_parse_error(self, path: pathlib.Path | str, err: ParseError) -> None:
        filename = str(path)
        if filename not in self.parse_errors:
            self.parse_errors[filename] = []
        self.parse_errors[filename].append(err)

    def record_provenance(
        self, path: pathlib.Path | str, provenance: ValidationProvenance
    ) -> None:
        self.provenance[str(path)] = provenance
