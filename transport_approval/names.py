"""Human-readable names for AnyIO typed attribute key objects.

``typed_attribute()`` returns a bare ``object()`` with no ``__name__``, so the
display name has to be resolved from the attribute set classes.
"""

from __future__ import annotations

from collections.abc import Container

from anyio.abc import SocketAttribute
from anyio.streams.tls import TLSAttribute

_ATTRIBUTE_NAMES: dict[object, str] = {}
for _set in (SocketAttribute, TLSAttribute):
    for _name in vars(_set):
        if not _name.startswith("_"):
            _ATTRIBUTE_NAMES[getattr(_set, _name)] = f"{_set.__name__}.{_name}"


def attr_name(key: object) -> str:
    return _ATTRIBUTE_NAMES.get(key, repr(key))


def named_keys(names: Container[str]) -> set[object]:
    return {key for key, name in _ATTRIBUTE_NAMES.items() if name in names}
