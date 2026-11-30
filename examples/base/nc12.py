#! /usr/bin/env python
#
# Declare the connection scope accepted by a management entry point and let
# the admission policy verify that the selected channel and device identity are
# allowed. Operations that must stay on the dedicated (private) network reject
# a remote endpoint with a clear reason, and every channel choice is recorded
# on the connection double.
#
# $ ./nc12.py 10.0.0.5

import sys
import warnings
warnings.simplefilter("ignore", DeprecationWarning)

from ncclient import manager
from ncclient.transport import (
    ConnectionPolicy,
    ConnectionScope,
    ConnectionScopeError,
    TransportKind,
)


def demo(host, user):
    policy = ConnectionPolicy()
    # Only the dedicated network may carry these management sessions.
    policy.allow(TransportKind.SSH, ConnectionScope.PRIVATE)
    policy.allow(TransportKind.LIBSSH, ConnectionScope.PRIVATE)

    try:
        with manager.connect(
                host=host,
                port=22,
                username=user,
                hostkey_verify=False,
                connection_policy=policy,
                connection_scope=ConnectionScope.PRIVATE) as m:
            print(m.get_config(source='running').data_xml)
    except ConnectionScopeError as err:
        print("connection refused: %s" % err)

    for decision in policy.double.decisions:
        print("%-7s admitted=%-5s %s"
              % (decision.kind.value, decision.admitted, decision.reason))


if __name__ == '__main__':
    demo(sys.argv[1], __import__('os').getenv("USER"))
