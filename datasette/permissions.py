import contextvars
import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, NamedTuple

_SQLITE_IDENTIFIER_CASE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"
)

# Context variable to track when permission checks should be skipped
_skip_permission_checks = contextvars.ContextVar(
    "skip_permission_checks", default=False
)

# Request-scoped cache of permission check results. The ASGI router sets
# this to a fresh dict at the start of each request, so cached verdicts
# never outlive a request or leak between actors. Keys are
# PermissionCacheKey tuples (see below) which pin the exact actor identity,
# the restriction scope that identity supplied, the action and the
# normalized resource. Values are booleans.
_permission_check_cache: contextvars.ContextVar[dict | None] = contextvars.ContextVar(
    "permission_check_cache", default=None
)

# Identity of the request currently being served, used to group permission
# checks into a request audit. The router sets these for each request.
_permission_request_id: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "permission_request_id", default=None
)
_permission_credential: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "permission_credential", default=None
)

# The RequestAudit for the request currently being served, or None.
_permission_audit: contextvars.ContextVar["RequestAudit | None"] = (
    contextvars.ContextVar("permission_audit", default=None)
)


def credential_kind(headers) -> str:
    """Classify the credentials a request presented.

    Returns ``"cookie"`` for a ``ds_actor`` cookie, ``"token"`` for a
    ``Bearer`` Authorization header, ``"cookie+token"`` for both,
    ``"other-authorization"`` for a non-Bearer Authorization header and
    ``"anonymous"`` when no credential was presented. The classification is
    derived only from the request itself, so it cannot be influenced by an
    earlier request's actor.
    """
    authorization = headers.get("authorization") or ""
    # Match the cookie name exactly: a value that happens to contain the
    # string "ds_actor" is not an authentication cookie.
    cookie_names = {
        part.split("=", 1)[0].strip()
        for part in (headers.get("cookie") or "").split(";")
        if part.strip()
    }
    has_cookie = "ds_actor" in cookie_names
    if authorization.lower().startswith("bearer "):
        return "cookie+token" if has_cookie else "token"
    if authorization:
        return "cookie+other-authorization" if has_cookie else "other-authorization"
    return "cookie" if has_cookie else "anonymous"


class RequestAudit:
    """One request's permission activity, for audit and debugging.

    ``checks`` holds the ``PermissionCheck`` records Datasette logged while
    serving the request. Each record names the cache phase it participated in
    and the scope the request identity actually supplied, so the final
    response and the cache's contribution can be corroborated.
    """

    def __init__(self, request_id, credential, method, path):
        self.request_id = request_id
        self.credential = credential
        self.method = method
        self.path = path
        self.status = None
        self.checks = []
        # Identity the request actually adopted after authentication ran.
        # These stay None when the request was not authenticated, so an
        # audit cannot mistake an earlier request's actor for this one's.
        self.actor_id = None
        self.identity_scope = None
        self.token = None
        self.used_default_actor = False
        # Set when a route returns a 401 after recognizing but rejecting a
        # presented token, so an audit can tell that apart from a denial.
        self.token_error = None

    def set_actor(self, actor: dict | None) -> None:
        "Record the actor this request actually adopted for its checks."
        from datasette.permissions import restriction_scope

        if isinstance(actor, dict):
            self.actor_id = actor.get("id")
            self.identity_scope = restriction_scope(actor)
            self.token = actor.get("token")
        else:
            self.actor_id = None
            self.identity_scope = None
            self.token = None

    def as_dict(self) -> dict:
        return {
            "request_id": self.request_id,
            "credential": self.credential,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "actor_id": self.actor_id,
            "identity_scope": self.identity_scope,
            "token": self.token,
            "used_default_actor": self.used_default_actor,
            "token_error": self.token_error,
            "cache_phases": self.cache_phases(),
            "checks": [check.as_dict() for check in self.checks],
        }

    def cache_phases(self) -> dict:
        "Count the cache phase of every check performed for this request."
        phases = {"fresh": 0, "hit": 0, "bypass": 0}
        for check in self.checks:
            phases[check.cache_phase] = phases.get(check.cache_phase, 0) + 1
        return phases


class PermissionCacheKey(NamedTuple):
    """The auditable contract for a permission cache entry.

    Every field must identify something that can change a verdict. A cache
    entry is only reusable for a request that reproduces all of these values
    exactly:

    ``actor_key``
        A stable digest of the complete actor dictionary, including every
        field that permission plugins receive, such as ``token`` and
        ``token_expires``.
    ``action``
        The canonical action name (full name, never an abbreviation).
    ``parent``
        The normalized resource parent, or None for global actions.
    ``child``
        The normalized resource child, or None.
    ``restriction_fingerprint``
        A digest of the actor's ``_r`` restriction block alone, so two
        requests for the same actor ID with different accepted restrictions
        can never share an entry.
    ``scope``
        The restriction scope the identity actually supplies, for example
        ``"unrestricted"``, ``"all:vi"`` or ``"resource:data/users:vt"``.
        This is recorded so an audit can compare it with what the request
        was granted.

    The first four fields keep the historical ``(actor_key, action, parent,
    child)`` positions so code and tests that index into a cache key keep
    working. The last two fields make the identity contract explicit.
    """

    actor_key: str | None
    action: str
    parent: str | None
    child: str | None
    restriction_fingerprint: str | None
    scope: str

    def as_dict(self) -> dict:
        return {
            "actor_key": self.actor_key,
            "action": self.action,
            "parent": self.parent,
            "child": self.child,
            "restriction_fingerprint": self.restriction_fingerprint,
            "scope": self.scope,
        }


def _canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, default=repr, separators=(",", ":"))


def _digest(value) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def actor_cache_key(actor: dict | None) -> str | None:
    """Digest of the full actor dictionary, or None for anonymous requests."""
    if actor is None:
        return None
    return _digest(actor)


def restriction_fingerprint(actor: dict | None) -> str | None:
    """Digest of the actor's ``_r`` restrictions, or None without them."""
    if actor is None or "_r" not in actor:
        return None
    return _digest(actor["_r"])


def restriction_scope(actor: dict | None) -> str:
    """Describe the restriction scope the actor actually supplies.

    The string is intentionally compact and stable so it can be logged and
    compared: ``unrestricted`` for actors without a ``_r`` block, otherwise
    ``all:<actions>``, ``database:<db>=<actions>`` and
    ``resource:<db>/<table>=<actions>`` segments joined by ``;``. Actions are
    kept exactly as they appear in the actor, because that is what the
    permission layer was given. For example, a token restricted to the
    ``view-table`` abbreviation on ``data``/``t`` becomes
    ``resource:data/t=vt``.
    """
    if actor is None:
        return "anonymous"
    if "_r" not in actor:
        return "unrestricted"
    restrictions = actor["_r"]
    if not isinstance(restrictions, dict):
        return "invalid:" + _digest(restrictions)[:12]

    parts = []

    def describe_actions(actions):
        if not isinstance(actions, list):
            return "invalid:" + _digest(actions)[:12]
        return ",".join(str(action) for action in actions)

    if restrictions.get("a"):
        parts.append("all:" + describe_actions(restrictions["a"]))
    for database, actions in (restrictions.get("d") or {}).items():
        parts.append(f"database:{database}={describe_actions(actions)}")
    for database, tables in (restrictions.get("r") or {}).items():
        for table, actions in (tables or {}).items():
            parts.append(f"resource:{database}/{table}={describe_actions(actions)}")
    return ";".join(parts) if parts else "empty"


class SkipPermissions:
    """Context manager to temporarily skip permission checks.

    This is not a stable API and may change in future releases.

    Usage:
        with SkipPermissions():
            # Permission checks are skipped within this block
            response = await datasette.client.get("/protected")
    """

    def __enter__(self):
        self.token = _skip_permission_checks.set(True)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        _skip_permission_checks.reset(self.token)
        return False


class Resource(ABC):
    """
    Base class for all resource types.

    Each subclass represents a type of resource (e.g., TableResource, DatabaseResource).
    The class itself carries metadata about the resource type.
    Instances represent specific resources.
    """

    # Class-level metadata (subclasses must define these)
    name: str = None  # e.g., "table", "database", "model"
    parent_class: type["Resource"] | None = None  # e.g., DatabaseResource for tables
    case_insensitive_child: bool = False

    @classmethod
    def normalize_child(cls, child: str | None) -> str | None:
        """Return a comparison key without changing the resource's display name."""
        if cls.case_insensitive_child and child is not None:
            # Match SQLite NOCASE: fold ASCII only, not Unicode lower/casefold.
            return child.translate(_SQLITE_IDENTIFIER_CASE)
        return child

    # Instance-level optional extra attributes
    reasons: list[str] | None = None
    include_reasons: bool | None = None

    def __init__(self, parent: str | None = None, child: str | None = None):
        """
        Create a resource instance.

        Args:
            parent: The parent identifier (meaning depends on resource type)
            child: The child identifier (meaning depends on resource type)
        """
        self.parent = parent
        self.child = child
        self._private = None  # Sentinel to track if private was set

    def __str__(self) -> str:
        return "/".join(
            str(part) for part in (self.parent, self.child) if part is not None
        )

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(parent={self.parent!r}, child={self.child!r})"
        )

    @property
    def private(self) -> bool:
        """
        Whether this resource is private (accessible to actor but not anonymous).

        This property is only available on Resource objects returned from
        allowed_resources() when include_is_private=True is used.

        Raises:
            AttributeError: If accessed without calling include_is_private=True
        """
        if self._private is None:
            raise AttributeError(
                "The 'private' attribute is only available when using "
                "allowed_resources(..., include_is_private=True)"
            )
        return self._private

    @private.setter
    def private(self, value: bool):
        self._private = value

    @classmethod
    def __init_subclass__(cls):
        """
        Validate resource hierarchy doesn't exceed 2 levels.

        Raises:
            ValueError: If this resource would create a 3-level hierarchy
        """
        super().__init_subclass__()

        if cls.parent_class is None:
            return  # Top of hierarchy, nothing to validate

        # Check if our parent has a parent - that would create 3 levels
        if cls.parent_class.parent_class is not None:
            # We have a parent, and that parent has a parent
            # This creates a 3-level hierarchy, which is not allowed
            raise ValueError(
                f"Resource {cls.__name__} creates a 3-level hierarchy: "
                f"{cls.parent_class.parent_class.__name__} -> {cls.parent_class.__name__} -> {cls.__name__}. "
                f"Maximum 2 levels allowed (parent -> child)."
            )

    @classmethod
    @abstractmethod
    async def resources_sql(cls, datasette, actor=None) -> str:
        """
        Return SQL query that returns all resources of this type.

        Must return two columns: parent, child
        """


class AllowedResource(NamedTuple):
    """A resource with the reason it was allowed (for debugging)."""

    resource: Resource
    reason: str


@dataclass(frozen=True, kw_only=True)
class Action:
    name: str
    description: str | None
    abbr: str | None = None
    resource_class: type[Resource] | None = None
    also_requires: str | None = None  # Optional action name that must also be allowed

    def normalize_child(self, child: str | None) -> str | None:
        if self.resource_class is None:
            return child
        return self.resource_class.normalize_child(child)

    @property
    def takes_parent(self) -> bool:
        """
        Whether this action requires a parent identifier when instantiating its resource.

        Returns False for global-only actions (no resource_class).
        Returns True for all actions with a resource_class (all resources require a parent identifier).
        """
        return self.resource_class is not None

    @property
    def takes_child(self) -> bool:
        """
        Whether this action requires a child identifier when instantiating its resource.

        Returns False for global actions (no resource_class).
        Returns False for parent-level resources (DatabaseResource - parent_class is None).
        Returns True for child-level resources (TableResource, QueryResource - have a parent_class).
        """
        if self.resource_class is None:
            return False
        return self.resource_class.parent_class is not None


_reason_id = 1


@dataclass
class PermissionSQL:
    """
    A plugin contributes SQL that yields:
      parent TEXT NULL,
      child  TEXT NULL,
      allow  INTEGER,    -- 1 allow, 0 deny
      reason TEXT

    For restriction-only plugins, sql can be None and only restriction_sql is provided.
    """

    sql: str | None = (
        None  # SQL that SELECTs the 4 columns above (can be None for restriction-only)
    )
    params: dict[str, Any] | None = (
        None  # bound params for the SQL (values only; no ':' prefix)
    )
    source: str | None = None  # System will set this to the plugin name
    restriction_sql: str | None = (
        None  # Optional SQL that returns (parent, child) for restriction filtering
    )

    @classmethod
    def allow(cls, reason: str, _allow: bool = True) -> "PermissionSQL":
        global _reason_id
        i = _reason_id
        _reason_id += 1
        return cls(
            sql=f"SELECT NULL AS parent, NULL AS child, {1 if _allow else 0} AS allow, :reason_{i} AS reason",
            params={f"reason_{i}": reason},
        )

    @classmethod
    def deny(cls, reason: str) -> "PermissionSQL":
        return cls.allow(reason=reason, _allow=False)


# This is obsolete, replaced by Action and ResourceType
@dataclass
class Permission:
    name: str
    abbr: str | None
    description: str | None
    takes_database: bool
    takes_resource: bool
    default: bool
    # This is deliberately undocumented: it's considered an internal
    # implementation detail for view-table/view-database and should
    # not be used by plugins as it may change in the future.
    implies_can_view: bool = False
