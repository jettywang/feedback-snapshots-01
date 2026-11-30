"""Help-desk NETCONF authorization layer.

The platform grants the help desk two and only two capabilities:

* read device state/configuration (the read RPCs);
* submit candidate configuration (``edit-config`` targeting ``candidate``).

The decision is always derived from the *real* operation name and the *real*
target datastore of the RPC that is about to be put on the wire. The set of
capabilities the device advertised is deliberately never consulted: the fact
that a server *can* accept a write (e.g. ``:writable-running``) does not mean
this application is allowed to send one.

Enforcement lives on the session boundary (:class:`AuthorizingSession`). Every
outbound message funnels through :meth:`ncclient.transport.Session.send`, so
the check also covers the vendor transformation entry points: custom
operations registered on a device handler, ``Manager.rpc()`` and
``Manager.dispatch()`` all end up as a serialized RPC at this boundary.
"""

import logging

from ncclient.xml_ import to_ele

logger = logging.getLogger("ncclient.authorization")

#: Read-only NETCONF operations. They never mutate a datastore.
READ_OPERATIONS = frozenset((
    "get",
    "get-config",
    "get-data",
    "get-schema",
))

#: Only this datastore may be the target of a write from the help desk.
CANDIDATE = "candidate"

#: The single write operation the help desk is permitted to issue.
EDIT_CONFIG = "edit-config"


class AuthorizationError(Exception):
    """Raised when an outbound RPC is not part of this authorization."""

    def __init__(self, request, reason):
        self.request = request
        self.reason = reason
        super(AuthorizationError, self).__init__(
            "operation %r rejected: %s" % (request.operation, reason)
        )


class RpcRequest(object):
    """Describes one outbound RPC in terms the policy can decide on.

    Only the operation name and the datastore(s) it actually addresses are
    retained. The configuration payload itself is irrelevant to the decision.
    """

    def __init__(self, operation, target=None, source=None,
                 namespace=None, message_id=None):
        self.operation = operation
        self.target = target
        self.source = source
        self.namespace = namespace
        self.message_id = message_id

    def __repr__(self):
        return "RpcRequest(operation=%r, target=%r, source=%r)" % (
            self.operation, self.target, self.source)


def _local_name(tag):
    """Strip the ``{namespace}`` prefix from a qualified element tag."""
    if tag is None:
        return None
    if tag.startswith("{"):
        return tag.split("}", 1)[1]
    return tag


def _datastore(node):
    """Return the datastore name carried by a ``<target>``/``<source>`` node.

    Standard NETCONF wraps the datastore as a child element (``<candidate/>``,
    ``<running/>`` ...), while a URL is carried in a ``<url>`` child. The
    first element child wins so both shapes are handled uniformly.
    """
    if node is None:
        return None
    for child in node:
        name = _local_name(child.tag)
        if name == "url":
            url = (child.text or "").strip()
            return url if url else "url"
        return name
    return None


def inspect_rpc(message):
    """Parse a serialized RPC (or an element) into an :class:`RpcRequest`.

    Returns ``None`` for messages that are not an RPC, e.g. the initial
    ``<hello>`` exchanged during connection setup.
    """
    root = to_ele(message)
    if _local_name(root.tag) != "rpc":
        return None

    message_id = root.get("message-id")
    if len(root) == 0:
        raise ValueError("rpc message has no operation element")
    op_node = root[0]
    namespace = None
    if op_node.tag.startswith("{"):
        namespace = op_node.tag[1:].split("}", 1)[0]
    operation = _local_name(op_node.tag)

    target = source = None
    for child in op_node:
        name = _local_name(child.tag)
        if name == "target":
            target = _datastore(child)
        elif name == "source":
            source = _datastore(child)

    return RpcRequest(operation, target=target, source=source,
                      namespace=namespace, message_id=message_id)


class HelpdeskPolicy(object):
    """The help-desk authorization: read plus candidate edits only.

    ``approved_operations`` lists vendor/custom operations that have gone
    through platform approval and remain usable. Their membership in the
    allow-list is what authorizes them -- the manager's advertised capabilities
    are never used as a substitute for this application-level decision.
    """

    def __init__(self, approved_operations=None):
        self._approved = set()
        for spec in approved_operations or ():
            if isinstance(spec, (tuple, list)):
                ns, name = spec
            else:
                ns, name = None, spec
            self._approved.add((ns, name))

    def is_approved_custom(self, request):
        if (request.namespace, request.operation) in self._approved:
            return True
        if (None, request.operation) in self._approved:
            return True
        return False

    def decide(self, request):
        """Return ``(allowed, reason)`` for *request* based on its real RPC."""
        if request.operation in READ_OPERATIONS:
            return True, "read operation"

        if request.operation == EDIT_CONFIG:
            if request.target == CANDIDATE:
                return True, "candidate configuration edit"
            return False, "edit-config target %r is not the candidate " \
                "datastore" % (request.target,)

        if self.is_approved_custom(request):
            return True, "approved custom operation"

        return False, "operation is neither a read, a candidate " \
            "edit-config, nor an approved custom operation"

    def authorize(self, request):
        allowed, reason = self.decide(request)
        if not allowed:
            logger.warning("blocked rpc %s: %s", request, reason)
            raise AuthorizationError(request, reason)
        logger.debug("allowed rpc %s: %s", request, reason)
        return request


class AuthorizingSession(object):
    """Session proxy that enforces a :class:`HelpdeskPolicy` on the boundary.

    Wrapping the session rather than individual manager methods means the rule
    is evaluated against the exact XML that would be transmitted, after every
    device-handler transformation has run. A denied RPC raises before the
    wrapped session's ``send`` is ever called, so nothing reaches the wire.
    Non-RPC messages such as the capability-exchange ``<hello>`` are forwarded
    untouched.
    """

    def __init__(self, session, policy=None):
        object.__setattr__(self, "_session", session)
        object.__setattr__(self, "_policy", policy or HelpdeskPolicy())

    def send(self, message):
        request = inspect_rpc(message)
        if request is not None:
            self._policy.authorize(request)
        return self._session.send(message)

    @property
    def policy(self):
        return self._policy

    def __getattr__(self, name):
        return getattr(self._session, name)

    def __setattr__(self, name, value):
        setattr(self._session, name, value)


def enforce_helpdesk(session, approved_operations=None):
    """Wrap *session* with the help-desk policy and return the proxy."""
    return AuthorizingSession(
        session, HelpdeskPolicy(approved_operations=approved_operations))
