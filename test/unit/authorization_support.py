"""In-memory transport and minimal device handlers for authorization tests.

Nothing here opens a socket. :class:`MemorySession` plays back a successful
``rpc-reply`` synchronously and keeps a transcript of the exact XML that was
handed to ``send``, so a test can prove whether an RPC reached the transport
at all and which operation/target it carried.
"""

from ncclient.capabilities import Capabilities
from ncclient.devices.default import DefaultDeviceHandler
from ncclient.operations.rpc import RPC
from ncclient.transport import SessionListener
from ncclient.xml_ import new_ele, new_ele_ns, to_ele, to_xml

VENDOR_NS = "http://example.com/netconf/small-device"

# Standard capabilities a small NETCONF device would advertise, including
# writable-running. The policy must ignore these when deciding.
SMALL_DEVICE_CAPABILITIES = [
    "urn:ietf:params:netconf:base:1.0",
    "urn:ietf:params:netconf:base:1.1",
    "urn:ietf:params:netconf:capability:candidate:1.0",
    "urn:ietf:params:netconf:capability:writable-running:1.0",
]


class MemorySession(object):
    """Stand-in transport recording every message accepted by ``send``."""

    def __init__(self, capabilities=None):
        self._server_capabilities = Capabilities(
            capabilities or SMALL_DEVICE_CAPABILITIES)
        self._client_capabilities = Capabilities(
            capabilities or SMALL_DEVICE_CAPABILITIES)
        self._listeners = set()
        self._id = "memory-session-1"
        self._connected = True
        self.sent = []

    @property
    def connected(self):
        return self._connected

    @property
    def id(self):
        return self._id

    @property
    def server_capabilities(self):
        return self._server_capabilities

    @property
    def client_capabilities(self):
        return self._client_capabilities

    def add_listener(self, listener):
        if not isinstance(listener, SessionListener):
            raise TypeError("listener must be a SessionListener")
        self._listeners.add(listener)

    def remove_listener(self, listener):
        self._listeners.discard(listener)

    def get_listener_instance(self, cls):
        for listener in self._listeners:
            if isinstance(listener, cls):
                return listener
        return None

    def take_notification(self, block, timeout):
        return None

    def scp(self):
        raise NotImplementedError

    def close(self):
        self._connected = False

    def _reply(self, message_id):
        reply = new_ele("rpc-reply", {"message-id": message_id})
        sub = new_ele("ok")
        reply.append(sub)
        return to_xml(reply)

    def send(self, message):
        # Only messages that survive authorization reach this method. Record
        # them, then deliver an ok reply in-line so synchronous RPCs complete.
        root = to_ele(message)
        message_id = root.get("message-id")
        self.sent.append(message)
        if message_id is not None:
            raw = self._reply(message_id)
            tag = to_ele(raw).tag
            for listener in list(self._listeners):
                listener.callback((tag, {"message-id": message_id}), raw)

    def operations_on_the_wire(self):
        """Return ``[(operation, target), ...]`` for every accepted RPC."""
        from ncclient.authorization import inspect_rpc
        result = []
        for message in self.sent:
            request = inspect_rpc(message)
            if request is not None:
                result.append((request.operation, request.target))
        return result


# --- Vendor custom operations ---------------------------------------------


class RebootDevice(RPC):
    """Approved help-desk custom action (standard NETCONF namespace)."""

    def request(self):
        return self._request(new_ele("reboot-device"))


class FactoryReset(RPC):
    """Pending-approval custom action; never on the allow-list."""

    def request(self):
        return self._request(new_ele("factory-reset"))


class VendorUpgrade(RPC):
    """Vendor-namespaced custom action; approved through its qualified name."""

    def request(self, version):
        node = new_ele_ns("upgrade-device", VENDOR_NS)
        node.set("version", version)
        return self._request(node)


class VendorRestart(RPC):
    """Vendor-namespaced custom action awaiting approval."""

    def request(self):
        return self._request(new_ele_ns("restart-device", VENDOR_NS))


class SmallDeviceAHandler(DefaultDeviceHandler):
    """First small device: standard-namespace custom operations."""

    def add_additional_operations(self):
        return {
            "reboot_device": RebootDevice,
            "factory_reset": FactoryReset,
        }


class SmallDeviceBHandler(DefaultDeviceHandler):
    """Second small device: vendor-namespaced custom operations."""

    def add_additional_operations(self):
        return {
            "upgrade_device": VendorUpgrade,
            "restart_device": VendorRestart,
        }
