from __future__ import annotations

import typing as t
import urllib.parse

import referencing
from referencing.jsonschema import DRAFT202012, Schema

from ..cachedownloader import CacheTransaction
from ..parsers import ParserSet
from ..utils import filename2path
from .result import LoadedSource


def dialect_of_document(data: t.Any) -> str | None:
    if not isinstance(data, dict):
        return None
    dialect = data.get("$schema")
    if not isinstance(dialect, str):
        return None
    return dialect


def _id_of(schema: dict[str, t.Any]) -> str | None:
    id_attribute = schema.get("$id")
    if isinstance(id_attribute, str):
        return id_attribute
    return None


def make_reference_registry(
    parsers: ParserSet,
    retrieval_uri: str | None,
    schema: dict[str, t.Any],
    transaction: CacheTransaction,
) -> referencing.Registry:
    id_attribute = _id_of(schema)

    schema_resource = referencing.Resource.from_contents(
        schema, default_specification=DRAFT202012
    )
    # mypy does not recognize that Registry is an `attrs` class and has `retrieve` as an
    # argument to its implicit initializer
    registry: referencing.Registry = referencing.Registry(  # type: ignore[call-arg]
        retrieve=create_retrieve_callable(
            parsers, retrieval_uri, id_attribute, transaction
        )
    )

    if retrieval_uri is not None:
        registry = registry.with_resource(uri=retrieval_uri, resource=schema_resource)
    if id_attribute is not None:
        registry = registry.with_resource(uri=id_attribute, resource=schema_resource)

    return registry


def load_references(
    parsers: ParserSet,
    retrieval_uri: str | None,
    schema: dict[str, t.Any],
    transaction: CacheTransaction,
    *,
    reset_source: t.Callable[[], None] | None = None,
) -> dict[str, LoadedSource]:
    """Fetch and parse every remote reference reachable from ``schema``.

    This does network work before a validator is built. It raises
    :class:`~check_jsonschema.cachedownloader.FailedDownloadError` when the
    transaction's policy does not permit fallback.

    If a download fails and fallback is allowed, the transaction switches to the
    approved copies. Every document in the generation must then come from that
    one approved version -- including references already downloaded, and the
    main schema. ``reset_source`` is called so the caller discards its parsed
    main document; this function then rebuilds every reference from the
    fallback entries alone.
    """
    id_attribute = _id_of(schema)
    references: dict[str, LoadedSource] = {}
    visited: set[str] = set()

    registry = make_reference_registry(parsers, retrieval_uri, schema, transaction)
    while True:
        registry = registry.crawl()
        pending = [
            uri
            for uri in _unresolved_remote_uris(registry)
            if uri not in visited
        ]
        if not pending:
            break
        for uri in pending:
            visited.add(uri)
            entry = _fetch_and_parse(parsers, transaction, uri)
            references[uri] = _loaded_source(parsers, uri, entry)
            # the fetch may have triggered fallback; stop and rebuild below
            if entry.origin == "fallback-cache":
                break
        registry = make_reference_registry(
            parsers, retrieval_uri, schema, transaction
        )

    if transaction.fallback_used:
        if reset_source is not None:
            reset_source()
        # Rebuild purely from the approved generation. Every fetch below hits
        # the fallback copy because the transaction stays in fallback mode.
        references = {}
        registry = make_reference_registry(
            parsers, retrieval_uri, schema, transaction
        )
        while True:
            registry = registry.crawl()
            pending = [
                uri
                for uri in _unresolved_remote_uris(registry)
                if uri not in references
            ]
            if not pending:
                break
            for uri in pending:
                entry = transaction.fetch(uri, role="ref")
                references[uri] = _loaded_source(parsers, uri, entry)
            registry = make_reference_registry(
                parsers, retrieval_uri, schema, transaction
            )

    return references


def _loaded_source(
    parsers: ParserSet, uri: str, entry: t.Any
) -> LoadedSource:
    parsed = parsers.parse_data_with_path(entry.content, uri, "json")
    return LoadedSource(
        uri=uri,
        content=entry.content,
        origin=entry.origin,
        dialect=dialect_of_document(parsed),
    )


def _unresolved_remote_uris(registry: referencing.Registry) -> list[str]:
    """Remote URIs which are referenced but not yet present in the registry."""
    known = set(registry)
    pending: list[str] = []
    for uri in known:
        try:
            resource = registry.get(uri)
        except Exception:
            continue
        # each document resolves its $refs against its own base URI, not the
        # root's, so that nested references fetch the right locations
        resource_id = resource.id()
        if resource_id is not None:
            base_uri = urllib.parse.urljoin(uri, resource_id)
        else:
            base_uri = uri
        for value in _iter_ref_values(resource.contents):
            full_uri = _resolve_ref(value, base_uri)
            if full_uri is None:
                continue
            if full_uri not in known and full_uri not in pending:
                pending.append(full_uri)
    return pending


def _iter_ref_values(data: t.Any) -> t.Iterator[str]:
    if isinstance(data, dict):
        for key, value in data.items():
            if key == "$ref" and isinstance(value, str):
                yield value
            else:
                yield from _iter_ref_values(value)
    elif isinstance(data, list):
        for value in data:
            yield from _iter_ref_values(value)


def _resolve_ref(value: str, base_uri: str | None) -> str | None:
    """Resolve a ``$ref`` value to a fragment-free remote URI, if it is remote."""
    scheme = urllib.parse.urlsplit(value).scheme
    if scheme == "" and base_uri is not None:
        full_uri = urllib.parse.urljoin(base_uri, value)
    elif scheme in ("http", "https"):
        full_uri = value
    else:
        return None
    # documents are cached and resolved by their base URI, without fragments
    return urllib.parse.urldefrag(full_uri).url


def _fetch_and_parse(
    parsers: ParserSet,
    transaction: CacheTransaction,
    uri: str,
) -> t.Any:
    def content_ok(content: bytes) -> None:
        parsers.parse_data_with_path(content, uri, "json")

    return transaction.fetch(uri, role="ref", content_ok=content_ok)


def create_retrieve_callable(
    parser_set: ParserSet,
    retrieval_uri: str | None,
    id_attribute: str | None,
    transaction: CacheTransaction,
) -> t.Callable[[str], referencing.Resource[Schema]]:
    base_uri = id_attribute
    if base_uri is None:
        base_uri = retrieval_uri

    cache = ResourceCache()

    def get_local_file(uri: str) -> t.Any:
        path = filename2path(uri)
        return parser_set.parse_file(path, "json")

    def retrieve_reference(uri: str) -> referencing.Resource[Schema]:
        scheme = urllib.parse.urlsplit(uri).scheme
        if scheme == "" and base_uri is not None:
            full_uri = urllib.parse.urljoin(base_uri, uri)
        else:
            full_uri = uri

        if full_uri in cache:
            return cache[full_uri]

        full_uri_scheme = urllib.parse.urlsplit(full_uri).scheme
        if full_uri_scheme in ("http", "https"):
            entry = _fetch_and_parse(parser_set, transaction, full_uri)
            parsed_object = parser_set.parse_data_with_path(
                entry.content, full_uri, "json"
            )
        else:
            parsed_object = get_local_file(full_uri)

        cache[full_uri] = parsed_object
        return cache[full_uri]

    return retrieve_reference


class ResourceCache:
    def __init__(self) -> None:
        self._cache: dict[str, referencing.Resource[Schema]] = {}

    def __setitem__(self, uri: str, data: t.Any) -> referencing.Resource[Schema]:
        resource = referencing.Resource.from_contents(
            data, default_specification=DRAFT202012
        )
        self._cache[uri] = resource
        return resource

    def __getitem__(self, uri: str) -> referencing.Resource[Schema]:
        return self._cache[uri]

    def __contains__(self, uri: str) -> bool:
        return uri in self._cache
