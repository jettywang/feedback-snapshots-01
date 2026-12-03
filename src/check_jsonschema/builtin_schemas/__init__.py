from __future__ import annotations

import importlib.resources
import json
import typing as t


class NoSuchSchemaError(ValueError):
    pass


VENDOR_PACKAGE = "check_jsonschema.builtin_schemas.vendor"
CUSTOM_PACKAGE = "check_jsonschema.builtin_schemas.custom"


def _resource_exists(package: str, resource: str) -> bool:
    try:
        return importlib.resources.files(package).joinpath(resource).is_file()
    except ModuleNotFoundError:
        return False


def locate_builtin_schema(name: str) -> tuple[str, str, str]:
    """Resolve a builtin schema name to ``(canonical_name, package, resource)``.

    The canonical name always carries an explicit ``vendor.`` or ``custom.``
    namespace, even when the input did not.
    """
    if name.startswith("vendor."):
        short = name[7:]
        package, namespace = VENDOR_PACKAGE, "vendor"
    elif name.startswith("custom."):
        short = name[7:]
        package, namespace = CUSTOM_PACKAGE, "custom"
    else:
        short = name
        # mirror get_builtin_schema: try custom first, then vendored
        if _resource_exists(CUSTOM_PACKAGE, f"{short}.json"):
            package, namespace = CUSTOM_PACKAGE, "custom"
        else:
            package, namespace = VENDOR_PACKAGE, "vendor"

    resource = f"{short}.json"
    if not _resource_exists(package, resource):
        raise NoSuchSchemaError(f"no builtin schema named {name} was found")
    return f"{namespace}.{short}", package, resource


def read_builtin_schema_bytes(name: str) -> tuple[str, str, str, bytes]:
    """Read the exact bytes of a builtin schema material.

    Returns ``(canonical_name, package, resource, content)``.  This is the
    content which ``get_builtin_schema`` parses, so digests of the returned
    bytes describe what validation actually reads.
    """
    canonical, package, resource = locate_builtin_schema(name)
    try:
        content = (
            importlib.resources.files(package).joinpath(resource).read_bytes()
        )
    except (FileNotFoundError, ModuleNotFoundError):
        raise NoSuchSchemaError(f"no builtin schema named {name} was found")
    return canonical, package, resource, content


def _get(package: str, resource: str, name: str) -> dict[str, t.Any]:
    try:
        return t.cast(
            "dict[str, t.Any]",
            json.loads(
                importlib.resources.files(package).joinpath(resource).read_bytes()
            ),
        )
    except (FileNotFoundError, ModuleNotFoundError):
        raise NoSuchSchemaError(f"no builtin schema named {name} was found")


def _get_vendored_schema(name: str) -> dict[str, t.Any]:
    return _get("check_jsonschema.builtin_schemas.vendor", f"{name}.json", name)


def _get_custom_schema(name: str) -> dict[str, t.Any]:
    return _get("check_jsonschema.builtin_schemas.custom", f"{name}.json", name)


def get_builtin_schema(name: str) -> dict[str, t.Any]:
    # first, look for an identifying prefix
    if name.startswith("vendor."):
        return _get_vendored_schema(name[7:])
    elif name.startswith("custom."):
        return _get_custom_schema(name[7:])

    # if there is no prefix, just try in order: first custom, then vendored
    try:
        return _get_custom_schema(name)
    except NoSuchSchemaError:
        return _get_vendored_schema(name)
