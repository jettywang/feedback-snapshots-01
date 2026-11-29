"""Tests for acme.connection_policy and its integration with acme.client.

The integration tests drive a real ``ClientV2``/``ClientNetwork`` pair against a
fully offline, in-memory transport.  No socket is ever opened: every request is
admitted by the connection policy first and then answered by a scripted fake
gateway, while the policy records a per-stage transport intent for each attempt.
"""
import datetime
import http.client as http_client
import unittest
from urllib.parse import urlsplit

import josepy as jose
import pytest

from acme import challenges
from acme import client as acme_client
from acme import connection_policy as cp
from acme import errors
from acme import messages
from acme._internal.tests import test_util

KEY = jose.JWKRSA.load(test_util.load_vector('rsa512_key.pem'))
CSR_PEM = test_util.load_vector('csr-mixed.pem')
CERT_PEM = test_util.load_vector('cert-san.pem')

# The internal gateway splits its directory and issuance services across three
# separately managed domains.
DIRECTORY_ORIGIN = 'https://dir.internal.example'
ISSUANCE_ORIGIN = 'https://issuance.internal.example'
CERT_ORIGIN = 'https://cert.internal.example'
UNAPPROVED_CERT_ORIGIN = 'https://cert.corp-internal.example'

DIRECTORY_URL = DIRECTORY_ORIGIN + '/acme/directory'
NEW_NONCE_URL = DIRECTORY_ORIGIN + '/acme/new-nonce'
NEW_ACCOUNT_URL = DIRECTORY_ORIGIN + '/acme/new-account'
NEW_ORDER_URL = ISSUANCE_ORIGIN + '/acme/new-order'
AUTHZ_URL = ISSUANCE_ORIGIN + '/acme/authz/1'
FINALIZE_URL = ISSUANCE_ORIGIN + '/acme/order/1/finalize'
ORDER_URL = ISSUANCE_ORIGIN + '/acme/order/1'
ACCOUNT_URL = DIRECTORY_ORIGIN + '/acme/account/1'

SESSION_A = 'https://dir.internal.example/acme/directory'
SESSION_B = 'https://dir.other-gateway.example/acme/directory'


class FakeResponse:
    """Minimal stand-in for a ``requests.Response`` used by the offline client."""

    def __init__(self, payload, status_code=http_client.OK, headers=None,
                 text=None, links=None):
        self._payload = payload
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self.headers = headers if headers is not None else {}
        self.links = links if links is not None else {}
        self._text = text
        self.encoding = 'utf-8'

    def json(self):
        return self._payload

    @property
    def text(self):
        return self._text if self._text is not None else ''

    @property
    def content(self):
        return (self.text or '').encode('utf-8')


class FakeTransport:
    """Scripted, offline transport that records what it actually sent."""

    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def __call__(self, method, url, *args, **kwargs):
        self.calls.append((method, url))
        response = self.responder(method, url, **kwargs)
        # Every successful ACME POST returns a fresh replay nonce.
        if method == 'POST' and 'Replay-Nonce' not in response.headers:
            response.headers['Replay-Nonce'] = jose.b64encode(b'next-nonce').decode()
        return response


def build_directory():
    return messages.Directory({
        'newAccount': NEW_ACCOUNT_URL,
        'newNonce': NEW_NONCE_URL,
        'newOrder': NEW_ORDER_URL,
    })


def build_identifier():
    return messages.Identifier(
        typ=messages.IDENTIFIER_FQDN, value='example.com')


def build_order_body(cert_url):
    return messages.Order(
        identifiers=(build_identifier(),),
        status=messages.STATUS_PENDING,
        authorizations=(AUTHZ_URL,),
        finalize=FINALIZE_URL,
        certificate=cert_url)


def build_valid_authz():
    challb = messages.ChallengeBody(
        uri=AUTHZ_URL + '/1', status=messages.STATUS_VALID,
        chall=challenges.DNS(token=jose.b64decode(
            'evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA')))
    authz = messages.Authorization(
        identifier=build_identifier(),
        challenges=(challb,),
        status=messages.STATUS_VALID)
    return messages.AuthorizationResource(body=authz, uri=AUTHZ_URL)


class ConnectionPolicyUnitTest(unittest.TestCase):
    """Direct tests for the registration and admission logic."""

    def test_origin_extraction_ignores_path_and_query(self):
        policy = cp.ConnectionPolicy.for_session(SESSION_A)
        policy.register(cp.PolicyScope.DIRECTORY, DIRECTORY_ORIGIN)
        assert policy.is_registered(
            cp.PolicyScope.DIRECTORY, DIRECTORY_URL + '?x=1#frag')

    def test_registered_origin_allows_subdomain_services(self):
        policy = cp.ConnectionPolicy.for_session(SESSION_A)
        policy.register(cp.PolicyScope.ISSUANCE,
                        'https://internal.example')
        assert policy.is_registered(cp.PolicyScope.ISSUANCE, ISSUANCE_ORIGIN + '/x')
        # A different registrable suffix is not a subdomain service.
        assert not policy.is_registered(
            cp.PolicyScope.ISSUANCE, 'https://notinternal.example/x')

    def test_subdomain_mismatched_scheme_or_port_is_rejected(self):
        policy = cp.ConnectionPolicy.for_session(SESSION_A)
        policy.register(cp.PolicyScope.DIRECTORY, 'https://internal.example')
        assert not policy.is_registered(
            cp.PolicyScope.DIRECTORY, 'http://dir.internal.example/acme')
        assert not policy.is_registered(
            cp.PolicyScope.DIRECTORY, 'https://dir.internal.example:8443/acme')

    def test_default_deny_records_pending_and_raises(self):
        policy = cp.ConnectionPolicy.for_session(SESSION_A)
        with pytest.raises(cp.ConnectionAdmissionError) as exc_info:
            policy.admit(cp.Stage.ORDER, 'POST', NEW_ORDER_URL)
        pending = exc_info.value.pending
        assert pending.stage is cp.Stage.ORDER
        assert pending.scope is cp.PolicyScope.ISSUANCE
        assert pending.origin == ISSUANCE_ORIGIN
        assert pending.directory_url == SESSION_A
        assert policy.pending_origins() == frozenset({ISSUANCE_ORIGIN})
        # The blocked attempt is still recorded as a pending intent.
        assert policy.intents[-1].decision is cp.Decision.PENDING

    def test_allowed_request_records_allowed_intent(self):
        policy = cp.ConnectionPolicy.for_session(SESSION_A)
        policy.register(cp.PolicyScope.ISSUANCE, ISSUANCE_ORIGIN)
        intent = policy.admit(cp.Stage.AUTHORIZATION, 'POST', AUTHZ_URL)
        assert intent.decision is cp.Decision.ALLOWED
        assert intent.stage is cp.Stage.AUTHORIZATION
        assert policy.allowed_intents() == [intent]
        assert policy.pending == []

    def test_scope_isolation_buckets_are_independent(self):
        policy = cp.ConnectionPolicy.for_session(SESSION_A)
        policy.register(cp.PolicyScope.DIRECTORY, DIRECTORY_ORIGIN)
        # Directory approval must not authorize an issuance destination.
        assert not policy.is_registered(cp.PolicyScope.ISSUANCE, NEW_ORDER_URL)
        with pytest.raises(cp.ConnectionAdmissionError):
            policy.admit(cp.Stage.ORDER, 'POST', NEW_ORDER_URL)

    def test_stage_to_scope_mapping(self):
        assert cp.Stage.DIRECTORY.scope is cp.PolicyScope.DIRECTORY
        assert cp.Stage.NONCE.scope is cp.PolicyScope.DIRECTORY
        assert cp.Stage.ACCOUNT.scope is cp.PolicyScope.DIRECTORY
        assert cp.Stage.ORDER.scope is cp.PolicyScope.ISSUANCE
        assert cp.Stage.AUTHORIZATION.scope is cp.PolicyScope.ISSUANCE
        assert cp.Stage.CHALLENGE.scope is cp.PolicyScope.ISSUANCE
        assert cp.Stage.FINALIZATION.scope is cp.PolicyScope.ISSUANCE
        assert cp.Stage.CERTIFICATE.scope is cp.PolicyScope.CERTIFICATE

    def test_sessions_do_not_share_registrations_or_pending_state(self):
        failed = cp.ConnectionPolicy.for_session(SESSION_A)
        failed.register(cp.PolicyScope.DIRECTORY, DIRECTORY_ORIGIN)
        with pytest.raises(cp.ConnectionAdmissionError):
            failed.admit(cp.Stage.ORDER, 'POST', NEW_ORDER_URL)

        # A separate, approved session against another directory starts empty.
        other = cp.ConnectionPolicy.for_session(SESSION_B)
        assert other.registered_origins(cp.PolicyScope.DIRECTORY) == frozenset()
        assert other.pending == []
        assert other.intents == []
        # The failed session's directory approval cannot be reused either.
        assert not other.is_registered(cp.PolicyScope.DIRECTORY, DIRECTORY_URL)

    def test_invalid_url_raises_value_error(self):
        policy = cp.ConnectionPolicy.for_session(SESSION_A)
        with pytest.raises(ValueError):
            policy.admit(cp.Stage.ORDER, 'POST', 'not-a-url')


class OfflineFakeOrderTest(unittest.TestCase):
    """End-to-end admission over a fully offline fake order."""

    def setUp(self):
        self.cert_url = CERT_ORIGIN + '/acme/cert/1'
        self.authzr = build_valid_authz()
        self.order_body = build_order_body(self.cert_url)
        self.deadline = datetime.datetime(9999, 9, 9)

    def _make_responder(self, cert_url):
        order_body = build_order_body(cert_url)
        valid_order = order_body.update(
            status=messages.STATUS_VALID, certificate=cert_url)

        def responder(method, url, **kwargs):
            if url == NEW_NONCE_URL:
                return FakeResponse(None, headers={'Replay-Nonce': 'nonce'})
            if url == NEW_ACCOUNT_URL:
                return FakeResponse(
                    messages.Registration(contact=(), key=KEY.public_key()).to_json(),
                    status_code=http_client.CREATED,
                    headers={'Location': ACCOUNT_URL})
            if url == NEW_ORDER_URL:
                return FakeResponse(order_body.to_json(),
                                    status_code=http_client.CREATED,
                                    headers={'Location': ORDER_URL})
            if url == AUTHZ_URL:
                return FakeResponse(self.authzr.body.to_json(),
                                    headers={'Location': AUTHZ_URL})
            if url == FINALIZE_URL:
                return FakeResponse(order_body.update(
                    status=messages.STATUS_PROCESSING).to_json())
            if url == ORDER_URL:
                return FakeResponse(valid_order.to_json())
            if url == cert_url:
                return FakeResponse(None, text=CERT_PEM)
            raise AssertionError(f'unexpected offline request to {url}')

        return responder

    def _build_client(self, policy, transport):
        net = acme_client.ClientNetwork(
            key=KEY, account=messages.RegistrationResource(
                body=messages.Registration(contact=(), key=KEY.public_key()),
                uri=ACCOUNT_URL),
            connection_policy=policy)
        # Pre-seed a nonce so the flow never needs a live newNonce round trip.
        net._nonces.add(b'seeded-nonce')  # pylint: disable=protected-access
        net.session.request = transport
        return acme_client.ClientV2(build_directory(), net)

    def _register_allowed_scopes(self, policy, cert_origin):
        policy.register(cp.PolicyScope.DIRECTORY, DIRECTORY_ORIGIN)
        policy.register(cp.PolicyScope.ISSUANCE, ISSUANCE_ORIGIN)
        policy.register(cp.PolicyScope.CERTIFICATE, cert_origin)

    def test_approved_entries_complete_full_order(self):
        policy = cp.ConnectionPolicy.for_session(SESSION_A)
        self._register_allowed_scopes(policy, CERT_ORIGIN)
        transport = FakeTransport(self._make_responder(self.cert_url))
        client = self._build_client(policy, transport)

        orderr = client.new_order(CSR_PEM)
        finalized = client.finalize_order(
            orderr, deadline=self.deadline)

        assert finalized.fullchain_pem == CERT_PEM
        # The transport only ever saw admitted, registered destinations.
        contacted = {urlsplit(url).netloc for _, url in transport.calls}
        assert CERT_ORIGIN.split('//')[1] in contacted

        # Every transport intent was allowed and grouped under the right scope.
        assert all(i.decision is cp.Decision.ALLOWED for i in policy.intents)
        labels = [i.stage for i in policy.intents]
        assert cp.Stage.ORDER in labels
        assert cp.Stage.AUTHORIZATION in labels
        assert cp.Stage.FINALIZATION in labels
        assert cp.Stage.CERTIFICATE in labels
        cert_intents = [i for i in policy.intents if i.scope is cp.PolicyScope.CERTIFICATE]
        assert cert_intents and all(i.origin == CERT_ORIGIN for i in cert_intents)
        assert policy.pending == []

    def test_unapproved_certificate_entry_is_held_pending(self):
        policy = cp.ConnectionPolicy.for_session(SESSION_A)
        # Directory and issuance entries are approved; the cert read is not.
        policy.register(cp.PolicyScope.DIRECTORY, DIRECTORY_ORIGIN)
        policy.register(cp.PolicyScope.ISSUANCE, ISSUANCE_ORIGIN)
        transport = FakeTransport(self._make_responder(self.cert_url))
        client = self._build_client(policy, transport)

        orderr = client.new_order(CSR_PEM)
        with pytest.raises(cp.ConnectionAdmissionError) as exc_info:
            client.finalize_order(
                orderr, deadline=self.deadline)

        pending = exc_info.value.pending
        assert pending.stage is cp.Stage.CERTIFICATE
        assert pending.scope is cp.PolicyScope.CERTIFICATE
        assert pending.origin == CERT_ORIGIN
        assert pending.url == self.cert_url

        # The blocked certificate request never reached the offline transport.
        contacted = {urlsplit(url).netloc for _, url in transport.calls}
        assert CERT_ORIGIN.split('//')[1] not in contacted
        # An accurate pending ledger entry is retained for later review.
        assert policy.pending_origins() == frozenset({CERT_ORIGIN})
        blocked = [i for i in policy.intents if i.decision is cp.Decision.PENDING]
        assert len(blocked) == 1
        assert blocked[0].stage is cp.Stage.CERTIFICATE

    def test_other_approved_directory_cannot_reuse_failed_session(self):
        # Session A reaches an unapproved cert origin and fails.
        failed_policy = cp.ConnectionPolicy.for_session(SESSION_A)
        failed_policy.register(cp.PolicyScope.DIRECTORY, DIRECTORY_ORIGIN)
        failed_policy.register(cp.PolicyScope.ISSUANCE, ISSUANCE_ORIGIN)
        failed_transport = FakeTransport(self._make_responder(self.cert_url))
        failed_client = self._build_client(failed_policy, failed_transport)
        orderr = failed_client.new_order(CSR_PEM)
        with pytest.raises(cp.ConnectionAdmissionError):
            failed_client.finalize_order(
                orderr, deadline=self.deadline)

        # Session B is an independently approved directory; it must not inherit
        # either session A's pending entry or its registrations.
        other_policy = cp.ConnectionPolicy.for_session(SESSION_B)
        other_transport = FakeTransport(self._make_responder(self.cert_url))
        other_client = self._build_client(other_policy, other_transport)
        # No scopes registered on session B: even the order call is held back.
        with pytest.raises(cp.ConnectionAdmissionError) as exc_info:
            other_client.new_order(CSR_PEM)
        assert exc_info.value.pending.origin == ISSUANCE_ORIGIN

        # Session B's ledger contains only its own pending origin; it neither
        # reuses session A's directory/issuance approvals nor its cert entry.
        assert other_policy.pending_origins() == frozenset({ISSUANCE_ORIGIN})
        assert CERT_ORIGIN not in other_policy.pending_origins()
        # Nothing was actually sent on session B's transport.
        assert other_transport.calls == []
        # Session A's own failed certificate entry remains untouched.
        assert failed_policy.pending_origins() == frozenset({CERT_ORIGIN})

    def test_missing_stage_with_policy_is_an_error(self):
        policy = cp.ConnectionPolicy.for_session(SESSION_A)
        net = acme_client.ClientNetwork(key=KEY, connection_policy=policy)
        net.session.request = FakeTransport(lambda *a, **k: FakeResponse(None))
        # Bypassing the stage-aware helpers and sending without a stage must not
        # be silently allowed while a policy is in force.
        with pytest.raises(errors.Error):
            net._send_request('GET', DIRECTORY_URL)  # pylint: disable=protected-access


if __name__ == '__main__':
    unittest.main()
