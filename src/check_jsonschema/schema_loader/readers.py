from __future__ import annotations

import enum
import json
import sys
import typing as t

import ruamel.yaml

from ..cachedownloader import CacheTransaction
from ..parsers import ParseError, ParserSet
from ..utils import filename2path
from .errors import SchemaParseError
from .result import LoadedSource

yaml = ruamel.yaml.YAML(typ="safe")


class _UnsetType(enum.Enum):
    UNSET = enum.auto


_UNSET = _UnsetType.UNSET


def _run_load_callback(
    schema_location: str, callback: t.Callable[[], dict[str, t.Any]]
) -> dict[str, t.Any]:
    try:
        schema = callback()
    # only local loads can raise the YAMLError, but catch for both cases for simplicity
    except (ValueError, ruamel.yaml.error.YAMLError) as e:
        raise SchemaParseError(schema_location) from e
    if not isinstance(schema, dict):
        raise SchemaParseError(schema_location)
    return schema


class LocalSchemaReader:
    def __init__(self, filename: str) -> None:
        self.path = filename2path(filename)
        self.filename = str(self.path)
        self.parsers = ParserSet()
        self._parsed_schema: dict[str, t.Any] | t.Literal[_UnsetType.UNSET] = _UNSET

    def get_retrieval_uri(self) -> str | None:
        return self.path.as_uri()

    def _read_impl(self) -> t.Any:
        return self.parsers.parse_file(self.path, default_filetype="json")

    def read_schema(self) -> dict[str, t.Any]:
        if self._parsed_schema is _UNSET:
            self._parsed_schema = _run_load_callback(self.filename, self._read_impl)
        return self._parsed_schema

    def read_source(self) -> LoadedSource:
        schema = self.read_schema()
        return LoadedSource(
            uri=self.get_retrieval_uri() or self.filename,
            content=self.path.read_bytes(),
            origin="local",
            dialect=_dialect(schema),
        )


class StdinSchemaReader:
    def __init__(self) -> None:
        self.parsers = ParserSet()
        self._parsed_schema: dict[str, t.Any] | t.Literal[_UnsetType.UNSET] = _UNSET

    def get_retrieval_uri(self) -> str | None:
        return None

    def read_schema(self) -> dict[str, t.Any]:
        if self._parsed_schema is _UNSET:
            try:
                loaded: dict[str, t.Any] = json.load(sys.stdin)
            except ValueError as e:
                raise ParseError("Failed to parse JSON from stdin") from e
            self._parsed_schema = loaded
            return self._parsed_schema
        else:
            return self._parsed_schema

    def read_source(self) -> LoadedSource:
        schema = self.read_schema()
        return LoadedSource(
            uri="<stdin>",
            content=json.dumps(schema, sort_keys=True).encode(),
            origin="stdin",
            dialect=_dialect(schema),
        )


class HttpSchemaReader:
    def __init__(
        self,
        url: str,
        transaction: CacheTransaction,
    ) -> None:
        self.url = url
        self.parsers = ParserSet()
        self.transaction = transaction
        self._parsed_schema: dict[str, t.Any] | t.Literal[_UnsetType.UNSET] = _UNSET
        self._loaded_content: bytes | None = None

    def get_retrieval_uri(self) -> str | None:
        return self.url

    def _read_impl(self) -> t.Any:
        entry = self.transaction.fetch(
            self.url,
            role="main",
            content_ok=lambda content: self.parsers.parse_data_with_path(
                content, self.url, default_filetype="json"
            ),
        )
        self._loaded_content = entry.content
        return self.parsers.parse_data_with_path(entry.content, self.url, "json")

    def read_schema(self) -> dict[str, t.Any]:
        if self._parsed_schema is _UNSET:
            self._parsed_schema = _run_load_callback(self.url, self._read_impl)
        return self._parsed_schema

    def reset(self) -> None:
        """Discard parsed state so the next read starts a fresh generation."""
        self._parsed_schema = _UNSET
        self._loaded_content = None

    def read_source(self) -> LoadedSource:
        schema = self.read_schema()
        assert self._loaded_content is not None
        return LoadedSource(
            uri=self.url,
            content=self._loaded_content,
            origin=(
                self.transaction.entry_for(self.url).origin
                if self.transaction.entry_for(self.url) is not None
                else "download"
            ),
            dialect=_dialect(schema),
        )


def _dialect(schema: t.Any) -> str | None:
    if not isinstance(schema, dict):
        return None
    dialect = schema.get("$schema")
    if not isinstance(dialect, str):
        return None
    return dialect
