"""Offline acceptance: a deferred consent page still knows how its request was confirmed.

Two authorization entry points carry the same client and scopes: an OpenID
Connect request object, signed by the client, and the OAuth 2.0 form parameters
sent the usual way. A request object is resolved before any consent page and kept
in the stored-request store; the form parameters are validated by the consent
page itself. Opening the consent page later must still show which of the two
confirmed the parameters, tied to one browser session.

The tests go through the real URLconf, database and consent template. Request
objects are made and verified locally, with the client's public JWK inline; no
network access is needed.
"""

import json
import time
from urllib.parse import parse_qs, urlparse

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse
from jwcrypto import jwk, jwt
from jwcrypto.common import base64url_encode

from oauth2_provider.authorization_server import stored_requests
from oauth2_provider.authorization_server.oidc import request_objects
from oauth2_provider.authorization_server.sessions import SESSION_ID_SESSION_KEY
from oauth2_provider.models import (
    AbstractStoredAuthorizationRequestSource,
    create_stored_authorization_request,
    get_application_model,
    get_stored_authorization_request_model,
)

from . import presets
from .common_testing import OAuth2ProviderTestCase as TestCase


Application = get_application_model()
StoredAuthorizationRequest = get_stored_authorization_request_model()
UserModel = get_user_model()

REDIRECT_URI = "http://example.org"
ISSUER = presets.OIDC_SETTINGS_RW["OIDC_ISS_ENDPOINT"]
CLIENT_KEY = jwk.JWK.generate(kty="RSA", size=2048, kid="provenance-client")
OTHER_KEY = jwk.JWK.generate(kty="RSA", size=2048, kid="provenance-other")


def _jwks(*keys):
    return json.dumps({"keys": [json.loads(key.export_public()) for key in keys]})


def unsigned_request_object(claims, header=None):
    header = header or {"alg": "none"}
    return f"{base64url_encode(json.dumps(header))}.{base64url_encode(json.dumps(claims))}."


def signed_request_object(claims, key=CLIENT_KEY, alg="RS256", **header):
    token = jwt.JWT(header={"alg": alg, "kid": key.kid, **header}, claims=claims)
    token.make_signed_token(key)
    return token.serialize()


@pytest.mark.usefixtures("oauth2_settings")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_REQUEST_OBJECTS)
class TestDeferredConsentProvenance(TestCase):
    """Store, read back and render both normal entry points for one client."""

    @classmethod
    def setUpTestData(cls):
        cls.test_user = UserModel.objects.create_user("test_user", "test@example.com", "123456")
        dev_user = UserModel.objects.create_user("dev_user", "dev@example.com", "123456")
        cls.application = Application.objects.create(
            name="Provenance Application",
            redirect_uris=REDIRECT_URI,
            user=dev_user,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            algorithm=Application.RS256_ALGORITHM,
            client_jwks=_jwks(CLIENT_KEY, OTHER_KEY),
        )

    def setUp(self):
        self.client = Client()
        self.client.login(username="test_user", password="123456")

    @property
    def authorize_url(self):
        return reverse("oauth2_provider:authorize")

    def form_request(self, **extra):
        """The OAuth 2.0 parameters sent the usual way: the traditional form path."""
        query = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "redirect_uri": REDIRECT_URI,
            "scope": "openid",
            "state": "form_state",
            "nonce": "form_nonce",
        }
        query.update(extra)
        return {name: value for name, value in query.items() if value is not None}

    def object_claims(self, **overrides):
        """The same client, redirect URI and scope, carried inside a request object."""
        claims = {
            "iss": self.application.client_id,
            "aud": ISSUER,
            "client_id": self.application.client_id,
            "response_type": "code",
            "redirect_uri": REDIRECT_URI,
            "scope": "openid",
            "state": "object_state",
            "nonce": "object_nonce",
            "exp": int(time.time()) + 300,
        }
        claims.update(overrides)
        return {name: value for name, value in claims.items() if value is not None}

    def reference(self, response):
        """The request_uri a stored request redirects to, and its stored row."""
        self.assertEqual(response.status_code, 302, response.content)
        location = urlparse(response["Location"])
        self.assertEqual(location.path, self.authorize_url)
        query = parse_qs(location.query)
        self.assertEqual(set(query), {"client_id", "request_uri"})
        self.assertEqual(query["client_id"], [self.application.client_id])
        request_uri = query["request_uri"][0]
        self.assertTrue(request_uri.startswith(stored_requests.REQUEST_URI_PREFIX))
        record = StoredAuthorizationRequest.objects.get(request_uri=request_uri)
        return request_uri, record

    def open_consent(self, request_uri):
        """Open the consent page for a stored reference and return it."""
        page = self.client.get(
            self.authorize_url,
            {"client_id": self.application.client_id, "request_uri": request_uri},
        )
        self.assertEqual(page.status_code, 200, page.content)
        return page

    def submit_consent(self, page):
        """Approve the page's form, posting to the URL the page was opened from."""
        form = {name: value for name, value in page.context_data["form"].initial.items() if value is not None}
        return self.client.post(page.wsgi_request.get_full_path(), {**form, "allow": "Authorize"})

    # -- the two entry points -------------------------------------------------

    def test_signed_request_object_keeps_its_source_through_the_store(self):
        response = self.client.get(
            self.authorize_url, self.form_request(request=signed_request_object(self.object_claims()))
        )
        request_uri, record = self.reference(response)

        # Stored: the reference is bound to the client, and the source is the
        # signed request object, not a value derived from the parameters.
        self.assertEqual(record.client_id, self.application.client_id)
        self.assertEqual(record.request_source, AbstractStoredAuthorizationRequestSource.REQUEST_OBJECT)
        self.assertTrue(record.session_id)
        self.assertEqual(record.session_id, self.client.session[SESSION_ID_SESSION_KEY])
        self.assertEqual(record.parameters["scope"], "openid")
        self.assertEqual(record.parameters["redirect_uri"], REDIRECT_URI)

        # Read back through the store's own API, the evidence survives.
        with pytest.raises(stored_requests.StoredAuthorizationRequestError):
            stored_requests.consume_authorization_request_data(request_uri, "another-client")
        self.assertEqual(
            StoredAuthorizationRequest.objects.get(request_uri=request_uri).request_source,
            AbstractStoredAuthorizationRequestSource.REQUEST_OBJECT,
        )

        # Presented: the deferred page reports the source and the same session.
        page = self.open_consent(request_uri)
        self.assertEqual(page.context_data["request_source"], "request_object")
        self.assertEqual(page.context_data["request_session_id"], record.session_id)
        self.assertContains(page, "signed request object")

    def test_form_request_reaches_consent_and_reports_form_source(self):
        response = self.client.get(self.authorize_url, self.form_request())

        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.context_data["application"], self.application)
        self.assertEqual(response.context_data["scopes"], ["openid"])
        self.assertEqual(response.context_data["request_source"], "form")
        self.assertTrue(response.context_data["request_session_id"])
        self.assertContains(response, "form parameters")
        self.assertFalse(StoredAuthorizationRequest.objects.exists())

        approved = self.submit_consent(response)
        self.assertEqual(approved.status_code, 302, approved.content)
        params = parse_qs(urlparse(approved["Location"]).query)
        self.assertEqual(params["state"], ["form_state"])
        self.assertIn("code", params)

    def test_same_client_and_scope_are_told_apart_by_source_and_session(self):
        # The same client and scope, once through each entry point.
        object_response = self.client.get(
            self.authorize_url, self.form_request(request=signed_request_object(self.object_claims()))
        )
        object_uri, object_record = self.reference(object_response)
        form_response = self.client.get(self.authorize_url, self.form_request())
        self.assertEqual(form_response.context_data["request_source"], "form")

        object_page = self.open_consent(object_uri)
        self.assertEqual(object_page.context_data["request_source"], "request_object")
        self.assertEqual(object_page.context_data["request_session_id"], object_record.session_id)
        self.assertNotEqual(
            object_page.context_data["request_source"], form_response.context_data["request_source"]
        )
        self.assertContains(object_page, "signed request object")
        self.assertNotContains(object_page, "form parameters")

        # Approval still completes the request object flow.
        approved = self.submit_consent(object_page)
        params = parse_qs(urlparse(approved["Location"]).query)
        self.assertEqual(params["state"], ["object_state"])
        self.assertIn("code", params)

    def test_unsigned_request_object_is_not_reported_as_signed(self):
        response = self.client.get(
            self.authorize_url, self.form_request(request=unsigned_request_object(self.object_claims()))
        )
        request_uri, record = self.reference(response)

        self.assertEqual(
            record.request_source, AbstractStoredAuthorizationRequestSource.REQUEST_OBJECT_UNSIGNED
        )
        page = self.open_consent(request_uri)
        self.assertEqual(page.context_data["request_source"], "request_object_unsigned")
        self.assertContains(page, "unsigned request object")

    # -- missing evidence -----------------------------------------------------

    @pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RO)
    def test_stored_request_without_a_recorded_source_reads_as_unknown(self):
        # A row written before sources were recorded, or by a producer that
        # cannot establish one. The store must not guess from the parameters.
        session = self.client.session
        session[SESSION_ID_SESSION_KEY] = "legacy-browser-session"
        session.save()
        record = create_stored_authorization_request(
            request_uri=f"{stored_requests.REQUEST_URI_PREFIX}legacy-reference",
            client_id=self.application.client_id,
            parameters=self.form_request(),
            expires_in=60,
            session_id="legacy-browser-session",
        )
        # Simulate the pre-migration value exactly: no evidence, not even the default.
        StoredAuthorizationRequest.objects.filter(pk=record.pk).update(source="")

        data = stored_requests.consume_authorization_request_data(
            f"{stored_requests.REQUEST_URI_PREFIX}legacy-reference",
            self.application.client_id,
            session_id="legacy-browser-session",
        )
        self.assertEqual(data.source, AbstractStoredAuthorizationRequestSource.UNKNOWN)
        self.assertEqual(data.parameters["scope"], "openid")

        # A second row, opened through the page, renders the same unknown source.
        record = create_stored_authorization_request(
            request_uri=f"{stored_requests.REQUEST_URI_PREFIX}legacy-page",
            client_id=self.application.client_id,
            parameters=self.form_request(),
            expires_in=60,
            session_id="legacy-browser-session",
        )
        StoredAuthorizationRequest.objects.filter(pk=record.pk).update(source="")
        page = self.open_consent(record.request_uri)
        self.assertEqual(page.context_data["request_source"], "unknown")
        self.assertContains(page, "unknown source")
        self.assertNotContains(page, "signed request object")
        self.assertNotContains(page, "form parameters")

    def test_unknown_source_stays_unknown_for_a_deferred_page(self):
        # A producer that resolved the request but could not tell how (an
        # integrator calling the store directly) stores no source.
        session = self.client.session
        session[SESSION_ID_SESSION_KEY] = "unbound-browser-session"
        session.save()
        request_uri = stored_requests.store_authorization_request(
            self.application.client_id,
            self.form_request(),
            expires_in=60,
            session_id="unbound-browser-session",
        )
        page = self.open_consent(request_uri)
        self.assertEqual(page.context_data["request_source"], "unknown")
        self.assertContains(page, "unknown source")

    def test_replayed_reference_is_refused(self):
        response = self.client.get(
            self.authorize_url, self.form_request(request=signed_request_object(self.object_claims()))
        )
        request_uri, record = self.reference(response)
        session_id = record.session_id

        self.open_consent(request_uri)
        replay = self.client.get(
            self.authorize_url,
            {"client_id": self.application.client_id, "request_uri": request_uri},
        )
        self.assertEqual(replay.status_code, 400)
        self.assertIn("already been used", replay.content.decode())
        self.assertNotIn(request_uri, response["Location"])
        self.assertEqual(session_id, self.client.session[SESSION_ID_SESSION_KEY])

    # -- session ownership ----------------------------------------------------

    def test_another_browser_cannot_resume_the_stored_request(self):
        response = self.client.get(
            self.authorize_url, self.form_request(request=signed_request_object(self.object_claims()))
        )
        request_uri, record = self.reference(response)
        other_browser = Client()
        other_browser.login(username="test_user", password="123456")

        refused = other_browser.get(
            self.authorize_url,
            {"client_id": self.application.client_id, "request_uri": request_uri},
        )
        self.assertEqual(refused.status_code, 400)
        self.assertIn("not issued to this browser session", refused.content.decode())

        # The refusal does not consume the reference: the session it was stored
        # for can still open the page, and the source is still right.
        page = self.open_consent(request_uri)
        self.assertEqual(page.context_data["request_source"], "request_object")
        self.assertEqual(page.context_data["request_session_id"], record.session_id)

    def test_session_binding_survives_login_for_an_anonymous_request_object(self):
        anonymous = Client()
        stored_url = anonymous.get(
            self.authorize_url,
            self.form_request(request=signed_request_object(self.object_claims(prompt="login"))),
        )["Location"]
        first_uri = parse_qs(urlparse(stored_url).query)["request_uri"][0]
        first_record = StoredAuthorizationRequest.objects.get(request_uri=first_uri)
        session_id = first_record.session_id
        # The login page is where an anonymous user is sent; its GET consumes the
        # first reference and stores the request again for the login to return to.
        login = urlparse(anonymous.get(stored_url)["Location"])
        self.assertTrue(login.path)

        anonymous.login(username="test_user", password="123456")
        page = anonymous.get(parse_qs(login.query)["next"][0])
        self.assertEqual(page.status_code, 200, page.content)
        self.assertEqual(page.context_data["request_source"], "request_object")
        self.assertEqual(page.context_data["request_session_id"], session_id)
        self.assertEqual(anonymous.session[SESSION_ID_SESSION_KEY], session_id)
        self.assertFalse(StoredAuthorizationRequest.objects.filter(request_uri=first_uri).exists())

    def test_request_object_resolution_reports_its_source(self):
        # The resolver's new API is what the store records; keep it pinned, so a
        # signed object is never downgraded to the unsigned vocabulary or vice versa.
        request = self.client.get(self.authorize_url, self.form_request()).wsgi_request
        parameters = {**self.form_request(), "request": signed_request_object(self.object_claims())}
        assembled, source = request_objects.resolve_request_object_with_source(
            {name: [value] for name, value in parameters.items()}, self.application, request
        )
        self.assertEqual(source, AbstractStoredAuthorizationRequestSource.REQUEST_OBJECT)
        self.assertEqual(assembled["state"], ["object_state"])
        self.assertNotIn("request", assembled)

        parameters["request"] = unsigned_request_object(self.object_claims())
        _assembled, source = request_objects.resolve_request_object_with_source(
            {name: [value] for name, value in parameters.items()}, self.application, request
        )
        self.assertEqual(source, AbstractStoredAuthorizationRequestSource.REQUEST_OBJECT_UNSIGNED)
