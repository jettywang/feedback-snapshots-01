"""Allowlist-based field projection for verified JWT claims.

The verification entry points (:func:`jwt.decode` and
:func:`jwt.decode_complete`) establish that a token is authentic and return
its complete, trusted claims.  Once that result is available, a service
that forwards account attributes to an event bus with other subscribers
must not forward the whole claim set.  It needs an explicit, reviewable list
of the claim paths that are allowed to cross the trust boundary.

This module implements that projection as a small, fail-closed policy
engine:

* A path is an explicit route through the claims.  It can be written as a
  dot-separated string (``"profile.email"``), as a sequence of keys and
  indices (``("profile", "email")``), or with bracket list indices
  (``"profile.tags[0]"``).
* Approving a path that ends at a mapping or list -- for example
  ``"profile"`` -- approves the **whole block**.  The entire subtree is
  copied, including every nested field and every list element.
* Approving a path that ends at a scalar -- for example
  ``"profile.email"`` -- approves **only that leaf**.  Sibling fields and
  parent blocks are never pulled in implicitly.
* Every emitted value is copied with :func:`copy.deepcopy`, so a projected
  view never shares mutable containers with the verified payload or with
  another view.  Mutating an outgoing event therefore cannot write back to
  the authentication result.
* Present ``None`` values and empty lists or mappings keep their exact
  shape.  Projection never drops falsy values.

The module has no dependency on the signing or verification machinery: it
consumes the mapping produced by a successful verification and never
mutates its input.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Iterable, Union, cast

__all__ = [
    "IDENTITY_CLAIM_PATHS",
    "ClaimProjector",
    "ProjectionError",
    "ProjectionPolicy",
    "ReadOnlyDict",
    "ReadOnlyList",
    "freeze_projection",
    "normalize_path",
    "project_claims",
    "project_verified",
]

#: Registered JWT claims that carry the correlation and identity details of
#: the same authentication.  Applications that want subscribers to correlate
#: a projected event with the verified token add these paths to their
#: allowlist explicitly; projection never includes them by default.
IDENTITY_CLAIM_PATHS: tuple[str, ...] = (
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
)

PathPart = Union[str, int]
PathSpec = Union[str, Sequence[PathPart]]
Allowlist = Iterable[PathSpec]

_MISSING = object()
_SEGMENT_RE = re.compile(r"^([^[\]]+)((?:\[\d+])*)$")
_INDEX_RE = re.compile(r"\[(\d+)]")


class ProjectionError(ValueError):
    """Raised when a projection policy, path, or input mapping is invalid."""


def _read_only_error() -> TypeError:
    return TypeError("projected claim view is read-only")


class ReadOnlyDict(dict[str, Any]):
    """A :class:`dict` that rejects mutation.

    It remains a real dict subclass so JSON serializers, ``isinstance``
    checks and ordinary read-only code keep working.
    """

    __slots__ = ()

    def __setitem__(self, key: str, value: Any) -> None:
        raise _read_only_error()

    def __delitem__(self, key: str) -> None:
        raise _read_only_error()

    def update(self, *args: Any, **kwargs: Any) -> None:
        raise _read_only_error()

    def pop(self, *args: Any, **kwargs: Any) -> Any:
        raise _read_only_error()

    def popitem(self) -> tuple[str, Any]:
        raise _read_only_error()

    def clear(self) -> None:
        raise _read_only_error()

    def setdefault(self, key: str, default: Any = None) -> Any:
        raise _read_only_error()


class ReadOnlyList(list[Any]):
    """A :class:`list` that rejects mutation while staying a real list."""

    __slots__ = ()

    def __setitem__(self, index: Any, value: Any) -> None:
        raise _read_only_error()

    def __delitem__(self, index: Any) -> None:
        raise _read_only_error()

    def append(self, item: Any) -> None:
        raise _read_only_error()

    def extend(self, items: Iterable[Any]) -> None:
        raise _read_only_error()

    def insert(self, index: Any, item: Any) -> None:
        raise _read_only_error()

    def remove(self, item: Any) -> None:
        raise _read_only_error()

    def pop(self, index: Any = -1) -> Any:
        raise _read_only_error()

    def clear(self) -> None:
        raise _read_only_error()

    def sort(self, *args: Any, **kwargs: Any) -> None:
        raise _read_only_error()

    def reverse(self) -> None:
        raise _read_only_error()


def normalize_path(spec: PathSpec) -> tuple[PathPart, ...]:
    """Normalize a path specification into a tuple of keys and indices.

    String paths use ``.`` between mapping keys and ``[n]`` for list
    indices, for example ``"profile.tags[0]"``.  Sequence paths may contain
    strings (mapping keys) and integers (list indices), for example
    ``("profile", "tags", 0)``.
    """
    if isinstance(spec, str):
        if not spec:
            raise ProjectionError("claim path must not be empty")

        parts: list[PathPart] = []
        for segment in spec.split("."):
            match = _SEGMENT_RE.fullmatch(segment)
            if match is None:
                raise ProjectionError(
                    f"invalid claim path segment {segment!r} in path {spec!r}"
                )
            key, suffix = match.groups()
            parts.append(key)
            parts.extend(int(index) for index in _INDEX_RE.findall(suffix))
        return tuple(parts)

    if isinstance(spec, Sequence) and not isinstance(spec, (bytes, bytearray)):
        raw_parts = tuple(spec)
        if not raw_parts:
            raise ProjectionError("claim path must not be empty")

        normalized: list[PathPart] = []
        for part in raw_parts:
            if isinstance(part, bool) or not isinstance(part, (str, int)):
                raise ProjectionError(
                    "claim path parts must be strings (mapping keys) or "
                    f"integers (list indices), got {part!r}"
                )
            if isinstance(part, str) and not part:
                raise ProjectionError("claim path mapping keys must not be empty")
            normalized.append(part)
        return tuple(normalized)

    raise ProjectionError(
        "claim path must be a dot-separated string or a sequence of "
        f"keys/indices, got {type(spec).__name__}"
    )


def freeze_projection(value: Any) -> Any:
    """Recursively wrap a projected structure in read-only containers.

    Mappings become :class:`ReadOnlyDict` and lists become
    :class:`ReadOnlyList`; scalars are returned unchanged.  The wrappers
    share no mutable state with the structure they wrap.
    """
    if isinstance(value, Mapping):
        return ReadOnlyDict(
            {key: freeze_projection(item) for key, item in value.items()}
        )
    if isinstance(value, list):
        return ReadOnlyList(freeze_projection(item) for item in value)
    return value


def extract_verified_payload(verified: Mapping[str, Any]) -> Mapping[str, Any]:
    """Return the claims mapping from a successful verification result.

    Accepts the plain payload returned by :func:`jwt.decode` and the
    complete result returned by :func:`jwt.decode_complete`
    (``{"header": ..., "payload": ..., "signature": ...}``).  Any other
    mapping is returned unchanged.
    """
    payload = verified.get("payload")
    header = verified.get("header")
    if (
        isinstance(payload, Mapping)
        and isinstance(header, Mapping)
        and "signature" in verified
    ):
        return cast("Mapping[str, Any]", payload)
    return verified


def _resolve(source: Any, path: tuple[PathPart, ...]) -> Any:
    """Resolve a normalized path in the verified claims; ``_MISSING`` if absent."""
    current: Any = source
    for part in path:
        if isinstance(part, int):
            if not isinstance(current, list) or part >= len(current):
                return _MISSING
            if part < 0 and part < -len(current):
                return _MISSING
            current = current[part]
        else:
            if not isinstance(current, Mapping) or part not in current:
                return _MISSING
            current = current[part]
    return current


def _new_skeleton_container(next_part: PathPart | None) -> Any:
    # A following integer segment means this container holds a list.
    return [] if isinstance(next_part, int) else {}


def _descend(container: Any, part: PathPart, next_part: PathPart | None) -> Any:
    """Descend one path step inside the output skeleton.

    Missing intermediate containers are created with the shape required by
    the next path segment.  Containers already copied from an approved
    block are reused so overlapping grants merge into one structure.
    """
    if isinstance(part, str):
        if not isinstance(container, dict):
            raise ProjectionError(
                f"path segment {part!r} requires a mapping at this level, "
                f"got {type(container).__name__}"
            )
        if part not in container:
            container[part] = _new_skeleton_container(next_part)
        return container[part]

    if not isinstance(container, list):
        raise ProjectionError(
            f"path index {part} requires a list at this level, "
            f"got {type(container).__name__}"
        )
    index = part + len(container) if part < 0 else part
    if index < 0:
        raise ProjectionError(f"list index {part} is out of range for skeleton")
    while len(container) <= index:
        container.append(None)
    if container[index] is None:
        container[index] = _new_skeleton_container(next_part)
    return container[index]


def _assign(root: dict[str, Any], path: tuple[PathPart, ...], value: Any) -> None:
    """Place a deep-copied value at ``path`` in the projected skeleton."""
    current: Any = root
    for depth, part in enumerate(path[:-1]):
        current = _descend(current, part, path[depth + 1])

    terminal = path[-1]
    if isinstance(terminal, str):
        if not isinstance(current, dict):
            raise ProjectionError(
                f"cannot assign leaf {terminal!r} at {path!r}: expected a "
                f"mapping, got {type(current).__name__}"
            )
        current[terminal] = value
        return

    if not isinstance(current, list):
        raise ProjectionError(
            f"cannot assign list index {terminal} at {path!r}: expected a "
            f"list, got {type(current).__name__}"
        )
    index = terminal + len(current) if terminal < 0 else terminal
    if index < 0:
        raise ProjectionError(f"list index {terminal} is out of range")
    if index >= len(current):
        if index == len(current):
            current.append(value)
        else:
            current.extend([None] * (index - len(current)))
            current.append(value)
    else:
        current[index] = value


def project_claims(
    claims: Mapping[str, Any],
    allowlist: Allowlist,
    *,
    readonly: bool = False,
    on_missing: str = "skip",
) -> dict[str, Any] | ReadOnlyDict:
    """Project ``claims`` onto the explicit paths in ``allowlist``.

    Args:
        claims: The verified claims mapping (the return value of
            :func:`jwt.decode`).
        allowlist: Iterable of path specs that are allowed to leave the
            trust boundary.  A container path approves the whole block; a
            leaf path approves only that leaf.
        readonly: When ``True``, return the projection wrapped in
            read-only dict/list proxies.
        on_missing: ``"skip"`` (default) omits approved paths that do not
            exist in the source.  ``"null"`` materializes them with a
            ``None`` value instead, so callers can assert the required
            empty state explicitly.

    Returns:
        A fresh projection containing only the approved routes.  All
        values are deep-copied and the input mapping is never modified.
    """
    if not isinstance(claims, Mapping):
        raise ProjectionError(
            "project_claims expects the verified claims mapping returned by "
            "jwt.decode() or jwt.decode_complete(), got "
            f"{type(claims).__name__}"
        )
    if on_missing not in ("skip", "null"):
        raise ProjectionError("on_missing must be either 'skip' or 'null'")

    paths = tuple(normalize_path(spec) for spec in allowlist)
    projected: dict[str, Any] = {}

    for path in paths:
        value = _resolve(claims, path)
        if value is _MISSING:
            if on_missing == "skip":
                continue
            value = None
        _assign(projected, path, copy.deepcopy(value))

    return freeze_projection(projected) if readonly else projected


def project_verified(
    verified: Mapping[str, Any],
    allowlist: Allowlist,
    *,
    readonly: bool = False,
    on_missing: str = "skip",
) -> dict[str, Any] | ReadOnlyDict:
    """Project a :func:`jwt.decode` or :func:`jwt.decode_complete` result."""
    return project_claims(
        extract_verified_payload(verified),
        allowlist,
        readonly=readonly,
        on_missing=on_missing,
    )


@dataclass(frozen=True)
class ProjectionPolicy:
    """A named, explicit allowlist for one outgoing view.

    The paths are normalized and validated when the policy is constructed,
    so a typo fails at configuration time rather than while an event is
    being produced.
    """

    name: str
    paths: Allowlist
    readonly: bool = False
    event_type: str | None = None

    def __post_init__(self) -> None:
        normalized = tuple(normalize_path(path) for path in self.paths)
        object.__setattr__(self, "paths", normalized)

    def project(
        self,
        claims: Mapping[str, Any],
        *,
        readonly: bool | None = None,
        on_missing: str = "skip",
    ) -> dict[str, Any] | ReadOnlyDict:
        """Project a raw claims mapping with this policy."""
        return project_claims(
            claims,
            self.paths,
            readonly=self.readonly if readonly is None else readonly,
            on_missing=on_missing,
        )

    def project_verified(
        self,
        verified: Mapping[str, Any],
        *,
        readonly: bool | None = None,
        on_missing: str = "skip",
    ) -> dict[str, Any] | ReadOnlyDict:
        """Project a ``decode``/``decode_complete`` result with this policy."""
        return self.project(
            extract_verified_payload(verified),
            readonly=readonly,
            on_missing=on_missing,
        )


class ClaimProjector:
    """Apply named projection policies to one verified result.

    A single verified authentication can feed several outlets with different
    clearance levels -- for example a public event on a shared bus and a
    restricted read-only internal audit view::

        projector = ClaimProjector({
            "public-event": ["jti", "sub", "profile.display_name"],
            "internal-audit": ["jti", "sub", "profile"],
        })
        public_event = projector.project("public-event", verified)
        internal_view = projector.project("internal-audit", verified)

    Each call returns an independent deep-copied structure, so mutating one
    outgoing object never affects the other views or the verified payload.
    """

    def __init__(
        self,
        policies: Mapping[str, Union[Allowlist, "ProjectionPolicy"]]
        | Iterable[ProjectionPolicy],
    ) -> None:
        self._policies: dict[str, ProjectionPolicy] = {}

        if isinstance(policies, Mapping):
            for name, spec in policies.items():
                if isinstance(spec, ProjectionPolicy):
                    self._policies[name] = ProjectionPolicy(
                        name=name,
                        paths=spec.paths,
                        readonly=spec.readonly,
                        event_type=spec.event_type,
                    )
                else:
                    self._policies[name] = ProjectionPolicy(
                        name=name, paths=tuple(spec)
                    )
        else:
            for policy in policies:
                if not isinstance(policy, ProjectionPolicy):
                    raise ProjectionError(
                        "ClaimProjector policies must be a mapping of name "
                        "to path iterable or an iterable of ProjectionPolicy"
                    )
                self._policies[policy.name] = policy

        if not self._policies:
            raise ProjectionError("ClaimProjector requires at least one policy")

    @property
    def names(self) -> tuple[str, ...]:
        """Names of the configured views, in configuration order."""
        return tuple(self._policies)

    def policy(self, name: str) -> ProjectionPolicy:
        """Return the policy registered under ``name``."""
        try:
            return self._policies[name]
        except KeyError:
            raise ProjectionError(
                f"unknown projection policy {name!r}; "
                f"configured policies: {', '.join(self.names)}"
            ) from None

    def project(
        self,
        name: str,
        verified: Mapping[str, Any],
        *,
        readonly: bool | None = None,
        on_missing: str = "skip",
    ) -> dict[str, Any] | ReadOnlyDict:
        """Build the named view from a verified decode result."""
        return self.policy(name).project_verified(
            verified, readonly=readonly, on_missing=on_missing
        )

    def project_all(
        self,
        verified: Mapping[str, Any],
    ) -> dict[str, dict[str, Any] | ReadOnlyDict]:
        """Build every configured view from one verified result."""
        payload = extract_verified_payload(verified)
        return {
            name: policy.project(payload) for name, policy in self._policies.items()
        }
