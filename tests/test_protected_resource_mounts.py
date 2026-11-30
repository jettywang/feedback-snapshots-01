"""Request-level acceptance: two local protected-resource mounts.

Covers the whole path a client takes for each mount:

1. an unauthenticated request gets a ``WWW-Authenticate`` challenge whose
   ``resource_metadata`` names *that mount's* document;
2. fetching that document yields the resource identifier the mount was approved
   for and that resource's authorization server;
3. a token issued by that authorization server (and audience-bound to the
   resource) opens the mount, while the other mount's identifier does not.
"""

from urllib.parse import parse_qs, urlparse

import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.test import override_settings

from oauth2_provider.models import get_access_token_model, get_application_model
from oauth2_provider.oauth2_validators import OAuth2Validator
from oauth2_provider.resource_server.decorators import protected_resource_metadata
from oauth2_provider.resource_server.mixins import ProtectedResourceMetadataMixin
from oauth2_provider.settings import oauth2_settings

from .common_testing import OAuth2ProviderTestCase as TestCase
from .utils import get_basic_auth_header, post_form


Application = get_application_model()
AccessToken = get_access_token_model()
UserModel = get_user_model()

CLEARTEXT_SECRET = "1234567890abcdefghijklmnopqrstuvwxyz"

RESOURCE_ONE = "http://testserver/api/v1"
RESOURCE_TWO = "http://testserver/api/v2"
DOC_ONE = "http://testserver/.well-known/oauth-protected-resource/api/v1"
DOC_TWO = "http://testserver/.well-known/oauth-protected-resource/api/v2"


pytestmark = pytest.mark.usefixtures("oauth2_settings")


class RejectUnapprovedResourceValidator(OAuth2Validator):
    """An authorization server that only issues tokens for approved resources."""

    def _validate_resource_uris(self, request, resources):
        super()._validate_resource_uris(request, resources)
        approved = oauth2_settings.protected_resources
        for resource in resources:
            if resource not in approved:
                from oauthlib.oauth2.rfc6749 import errors

                raise errors.CustomOAuth2Error(
                    error="invalid_target",
                    description=f"{resource!r} is not an approved protected resource.",
                    request=request,
                )


@pytest.mark.nologinrequiredmiddleware
@override_settings(ROOT_URLCONF="tests.urls_two_protected_resources")
class TestTwoProtectedResourceMounts(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = UserModel.objects.create_user("test_user", "test@example.com", "123456")
        cls.application = Application.objects.create(
            name="Two Mounts Client",
            redirect_uris="http://example.org",
            user=cls.user,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            client_secret=CLEARTEXT_SECRET,
        )

    def setUp(self):
        self.oauth2_settings.OAUTH2_PROTECTED_RESOURCES = {
            RESOURCE_ONE: {
                "authorization_servers": ["https://as-one.example.com"],
                "scopes_supported": ["read"],
                "resource_name": "Things v1",
            },
            RESOURCE_TWO: {
                "authorization_servers": ["https://as-two.example.com"],
                "scopes_supported": ["read", "write"],
                "resource_name": "Things v2",
            },
        }
        self.oauth2_settings.SCOPES = {"read": "Read", "write": "Write"}
        self.oauth2_settings.PKCE_REQUIRED = False
        self.oauth2_settings.ALWAYS_RELOAD_OAUTHLIB_CORE = True
        self.oauth2_settings.OAUTH2_VALIDATOR_CLASS = RejectUnapprovedResourceValidator

    # --- 1. Challenge -------------------------------------------------------

    def test_each_mount_challenges_with_its_own_metadata_document(self):
        one = self.client.get("/api/v1/things/")
        two = self.client.get("/api/v2/things/")

        self.assertEqual(
            one.status_code, 401, (one.get("Location"), one.content, one.get("WWW-Authenticate"))
        )
        self.assertEqual(
            two.status_code, 401, (two.get("Location"), two.content, two.get("WWW-Authenticate"))
        )
        assert f'resource_metadata="{DOC_ONE}"' in one["WWW-Authenticate"]
        assert f'resource_metadata="{DOC_TWO}"' in two["WWW-Authenticate"]
        # Cross-check: neither mount leaks the other's document.
        assert DOC_TWO not in one["WWW-Authenticate"]
        assert DOC_ONE not in two["WWW-Authenticate"]

    # --- 2. Discovery -------------------------------------------------------

    def test_each_document_matches_its_mount_and_names_its_authorization_server(self):
        one = self.client.get(urlparse(DOC_ONE).path)
        two = self.client.get(urlparse(DOC_TWO).path)

        self.assertEqual(one.status_code, 200)
        self.assertEqual(two.status_code, 200)
        self.assertEqual(
            one.json(),
            {
                "resource": RESOURCE_ONE,
                "authorization_servers": ["https://as-one.example.com"],
                "scopes_supported": ["read"],
                "bearer_methods_supported": ["header"],
                "resource_name": "Things v1",
            },
        )
        self.assertEqual(
            two.json(),
            {
                "resource": RESOURCE_TWO,
                "authorization_servers": ["https://as-two.example.com"],
                "scopes_supported": ["read", "write"],
                "bearer_methods_supported": ["header"],
                "resource_name": "Things v2",
            },
        )
        # RFC 9728 section 3.3: the identifier must be identical to what the
        # well-known URL was derived from. The challenge pointed at that URL.
        assert one.json()["resource"] == RESOURCE_ONE
        assert two.json()["resource"] == RESOURCE_TWO

    def test_unapproved_resource_path_is_not_published(self):
        response = self.client.get("/.well-known/oauth-protected-resource/api/v3")
        self.assertEqual(response.status_code, 404)

    # --- 3. Successful authorized access -----------------------------------

    def _authorize_and_token(self, resource):
        self.client.force_login(self.user)
        response = self.client.post(
            "/o/authorize/",
            {
                "client_id": self.application.client_id,
                "state": "state",
                "scope": "read",
                "redirect_uri": "http://example.org",
                "response_type": "code",
                "resource": resource,
                "allow": True,
            },
        )
        self.assertEqual(response.status_code, 302, response)
        assert "code=" in response["Location"]
        code = parse_qs(urlparse(response["Location"]).query)["code"][0]

        token_response = post_form(
            self.client,
            "/o/token/",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "http://example.org",
            },
            **get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET),
        )
        self.assertEqual(token_response.status_code, 200, token_response.content)
        token = token_response.json()["access_token"]
        return AccessToken.objects.get(token_checksum=self._checksum(token))

    @staticmethod
    def _checksum(token):
        import hashlib

        return hashlib.sha256(token.encode()).hexdigest()

    def test_token_bound_to_one_resource_opens_only_that_mount(self):
        token = self._authorize_and_token(RESOURCE_ONE)
        assert token.resource == [RESOURCE_ONE]

        auth = {"HTTP_AUTHORIZATION": f"Bearer {token.token}"}
        one = self.client.get("/api/v1/things/", **auth)
        two = self.client.get("/api/v2/things/", **auth)

        self.assertEqual(one.status_code, 200)
        self.assertEqual(one.json(), {"mount": "v1", "resource_owner": "test_user"})
        # The same valid token is not audience-bound to the other mount: RFC 6750
        # treats that as invalid_token (401), not insufficient_scope.
        self.assertEqual(two.status_code, 401)
        assert 'error="invalid_token"' in two["WWW-Authenticate"]
        assert f'resource_metadata="{DOC_TWO}"' in two["WWW-Authenticate"]

    def test_each_mount_has_a_working_authorized_example(self):
        for resource, path, mount in [
            (RESOURCE_ONE, "/api/v1/things/", "v1"),
            (RESOURCE_TWO, "/api/v2/things/", "v2"),
        ]:
            token = self._authorize_and_token(resource)
            response = self.client.get(path, HTTP_AUTHORIZATION=f"Bearer {token.token}")
            self.assertEqual(response.status_code, 200, response)
            self.assertEqual(response.json(), {"mount": mount, "resource_owner": "test_user"})
            token.delete()

    # --- Other surfaces use the same approval ------------------------------

    def test_decorator_mount_rejects_the_other_resources_token(self):
        from django.http import JsonResponse
        from django.test import RequestFactory

        @protected_resource_metadata(resource_identifier=RESOURCE_ONE)
        def v1_view(request):
            return JsonResponse({"mount": "v1"})

        @protected_resource_metadata(resource_identifier=RESOURCE_TWO)
        def v2_view(request):
            return JsonResponse({"mount": "v2"})

        token = self._authorize_and_token(RESOURCE_ONE)
        auth = {"HTTP_AUTHORIZATION": f"Bearer {token.token}"}
        factory = RequestFactory()

        # The decorator has no URL path of its own; use the mount path so the
        # validator's own RFC 8707 audience check sees the same identifier.
        accepted = v1_view(factory.get("/api/v1/things/", **auth))
        self.assertEqual(accepted.status_code, 200, accepted.get("WWW-Authenticate"))
        rejected = v2_view(factory.get("/api/v1/things/", **auth))
        self.assertEqual(rejected.status_code, 401)
        assert 'error="invalid_token"' in rejected["WWW-Authenticate"]
        assert f'resource_metadata="{DOC_TWO}"' in rejected["WWW-Authenticate"]

    # --- Configuration errors ----------------------------------------------

    def test_resource_identifier_must_be_approved(self):
        """A view bound to a resource that was never approved fails loudly."""

        class UnapprovedView:
            resource_identifier = "http://testserver/api/not-approved"

        # Directly exercise the shared validation the mixin/decorator/authenticator
        # all use, without re-declaring a URLconf.
        view = ProtectedResourceMetadataMixin()
        view.resource_identifier = UnapprovedView.resource_identifier
        with pytest.raises(ImproperlyConfigured, match="not approved|not in"):
            view.validate_resource_configuration()

    def test_malformed_registry_is_a_configuration_error(self):
        self.oauth2_settings.OAUTH2_PROTECTED_RESOURCES = {
            "not-a-url": {"authorization_servers": ["https://as.example.com"]}
        }
        with pytest.raises(ImproperlyConfigured, match="invalid resource identifier"):
            oauth2_settings.protected_resources

    def test_registry_typo_is_a_configuration_error(self):
        self.oauth2_settings.OAUTH2_PROTECTED_RESOURCES = {
            RESOURCE_ONE: {"authorization_server": ["https://as.example.com"]}
        }
        with pytest.raises(ImproperlyConfigured, match="unknown option"):
            oauth2_settings.protected_resources

    # --- Backwards compatibility -------------------------------------------

    def test_legacy_config_without_registry_is_unchanged(self):
        self.oauth2_settings.OAUTH2_PROTECTED_RESOURCES = {}
        self.oauth2_settings.OAUTH2_PROTECTED_RESOURCE_IDENTIFIER = "https://legacy.example.com/api"

        document = self.client.get("/.well-known/oauth-protected-resource")
        self.assertEqual(document.status_code, 200)
        self.assertEqual(document.json()["resource"], "https://legacy.example.com/api")

        # A view without a resource identifier still advertises the server default.
        from oauth2_provider.resource_server.views.generic import ProtectedResourceMetadataView

        class LegacyView(ProtectedResourceMetadataView):
            def get(self, request, *args, **kwargs):
                from django.http import JsonResponse

                return JsonResponse({"ok": True})

        from django.test import RequestFactory

        response = LegacyView.as_view()(RequestFactory().get("/legacy/"))
        self.assertEqual(response.status_code, 401)
        assert "resource_metadata=" in response["WWW-Authenticate"]
