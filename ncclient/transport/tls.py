# Copyright (c) Siemens AG, 2022
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import logging
import socket
import sys
import threading

from io import BytesIO as StringIO
from socket import AF_INET, SOCK_STREAM
from ssl import CERT_REQUIRED, SSLContext, SSLError

from ncclient.capabilities import Capabilities
from ncclient.logging_ import SessionLoggerAdapter
from ncclient.transport.errors import TLSError
from ncclient.transport.diagnostics import (
    PREFLIGHT, REMOTE_VERIFICATION, TRANSPORT_ESTABLISHED, annotate_error,
)
from ncclient.transport.session import Session
from ncclient.transport.parser import DefaultXMLParser

logger = logging.getLogger("ncclient.transport.tls")

DEFAULT_TLS_NETCONF_PORT = 6513
DEFAULT_TLS_TIMEOUT = 120

BUF_SIZE = 4096


def _certificate_fingerprint(certfile):
    """Return a SHA-256 fingerprint of the certificate file's bytes.

    This is deliberately file-based so a temporary or replacement certificate
    can be identified from the failed attempt without needing a working TLS
    stack or parsing the certificate's validity dates.
    """
    try:
        import hashlib
        with open(certfile, 'rb') as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        return ':'.join(digest[i:i + 2] for i in range(0, len(digest), 2))
    except Exception:
        return None


class TLSSession(Session):

    def __init__(self, device_handler):
        capabilities = Capabilities(device_handler.get_capabilities())
        Session.__init__(self, capabilities)
        self._host = None
        self._connected = False
        self._socket = None
        self._buffer = StringIO()
        self._device_handler = device_handler
        self._message_list = []
        self._closing = threading.Event()
        self.parser = DefaultXMLParser(self)
        self.logger = SessionLoggerAdapter(logger, {'session': self})
        self._trace.transport = 'TLS'

    def _dispatch_message(self, raw):
        self.logger.info("Received message from host")
        self.logger.debug("Received:\n%s", raw)
        return super(TLSSession, self)._dispatch_message(raw)

    def close(self):
        self._closing.set()
        self._socket.close()
        self._connected = False

    def connect(self, host=None, port=DEFAULT_TLS_NETCONF_PORT,
                keyfile=None, certfile=None, ca_certs=None,
                protocol=None, check_hostname=True, server_hostname=None,
                timeout=DEFAULT_TLS_TIMEOUT):
        """Establish NETCONF session via TLS.

        :param host: Hostname or IP address to connect to.
        :param port: Port number which would be used for connection, the
            default value is 6513 (`DEFAULT_TLS_NETCONF_PORT`).
        :param certfile: Points to file in PEM format with client's certificate
            and optionally with client's private key.
        :param keyfile: Points to file with client's private key in PEM format,
            if the latter is not in certfile.
        :param ca_certs: Points to file containing a list of certificates,
            which should be used to verify server certificate.
        :param protocol: Protocol version to use. Should be either
            ssl.PROTOCOL_TLS_CLIENT for Python 3.6+, or ssl.PROTOCOL_TLS
            for older versions.
        :param check_hostname: If set to True, perform verification of the
            hostname during the handshake.
        :param server_hostname: If set, is used upon hostname checking instead
            of the `host` parameter.
        :param timeout: Specifies the connection timeout, defaults to
            120 seconds (`DEFAULT_TLS_TIMEOUT`).

        :raise TLSError if the connection can not be established.
        """
        trace = self._trace
        trace.begin_attempt()
        missing = None
        if host is None:
            missing = 'Missing host'
        elif certfile is None:
            missing = 'Missing client certificate file'
        elif protocol is None:
            missing = 'Missing TLS protocol'
        if missing is not None:
            trace.fail(
                PREFLIGHT, missing,
                host=host, port=port, certfile=certfile,
                protocol=protocol, check_hostname=check_hostname,
            )
            raise annotate_error(TLSError(missing), trace)
        trace.confirm(
            PREFLIGHT,
            detail="TLS connection parameters accepted",
            host=host,
            port=port,
            certfile=certfile,
            certificate_sha256=_certificate_fingerprint(certfile),
            check_hostname=check_hostname,
        )

        ssl_context = SSLContext(protocol)
        ssl_context.verify_mode = CERT_REQUIRED
        ssl_context.check_hostname = check_hostname
        try:
            ssl_context.load_cert_chain(certfile=certfile, keyfile=keyfile)
        except SSLError:
            trace.fail(REMOTE_VERIFICATION,
                       'Bad client private key / certificate pair',
                       certfile=certfile, keyfile=keyfile)
            raise annotate_error(
                TLSError('Bad client private key / certificate pair'), trace)
        except IOError:
            trace.fail(REMOTE_VERIFICATION,
                       'Private key / certificate pair not found',
                       certfile=certfile, keyfile=keyfile)
            raise annotate_error(
                TLSError('Private key / certificate pair not found'), trace)

        if ca_certs:
            try:
                ssl_context.load_verify_locations(cafile=ca_certs)
            except SSLError:
                trace.fail(REMOTE_VERIFICATION,
                           'Bad Certification Authority file',
                           ca_certs=ca_certs)
                raise annotate_error(
                    TLSError('Bad Certification Authority file'), trace)
            except IOError:
                trace.fail(REMOTE_VERIFICATION,
                           'CA certificate file not found', ca_certs=ca_certs)
                raise annotate_error(
                    TLSError('CA certificate file not found'), trace)

        sock = socket.socket(AF_INET, SOCK_STREAM)
        ssl_sock = ssl_context.wrap_socket(
            sock, do_handshake_on_connect=False,
            server_hostname=server_hostname or host)
        ssl_sock.settimeout(timeout)

        try:
            ssl_sock.connect((host, port))
        except Exception:
            detail = "Could not connect to %s:%s" % (host, port)
            trace.fail(TRANSPORT_ESTABLISHED, detail,
                       host=host, port=port)
            raise annotate_error(TLSError(detail), trace)

        try:
            ssl_sock.do_handshake()
        except Exception as exc:
            trace.fail(
                REMOTE_VERIFICATION,
                "Unsuccessful TLS handshake with %s:%s" % (host, port),
                host=host, port=port, phase="handshake",
                certificate_sha256=_certificate_fingerprint(certfile),
                verify_code=getattr(exc, 'verify_code', None),
                verify_message=getattr(exc, 'verify_message', None),
            )
            raise annotate_error(
                TLSError("Unsuccessful TLS handshake with %s:%s" % (host, port)),
                trace)

        trace.confirm(
            TRANSPORT_ESTABLISHED,
            detail="TLS handshake completed",
            host=host,
            port=port,
            certificate_sha256=_certificate_fingerprint(certfile),
        )
        self._host = host
        self._socket = ssl_sock
        self._connected = True
        try:
            self._post_connect()
        except Exception as exc:
            raise annotate_error(exc, trace)

    def _transport_read(self):
        return self._socket.recv(BUF_SIZE)

    def _transport_write(self, data):
        return self._socket.send(data)

    def _transport_register(self, selector, event):
        selector.register(self._socket, event)

    def _send_ready(self):
        # In contrast to Paramiko's `Channel`, pure python sockets do not
        # expose `send_ready()` function.
        return True

    @property
    def host(self):
        """Host this session is connected to, or None if not connected."""
        if hasattr(self, '_host'):
            return self._host
        return None
