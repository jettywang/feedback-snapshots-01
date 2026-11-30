from unittest import mock
from urllib.parse import parse_qs, urlparse

import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from oauth2_provider.core import redirect_diagnostics as diag
from oauth2_provider.models import (
    check_redirect_to_uri_allowed,
    get_application_model,
    get_redirect_uri_mismatch_diagnostic_model,
)

from .common_testing import OAuth2ProviderTestCase as TestCase
from .utils import get_basic_auth_header, post_form


Application = get_application_model()
Diagnostic = get_redirect_uri_mismatch_diagnostic_model()
UserModel = get_user_model()

CLEARTEXT_SECRET = "1234567890abcdefghijklmnopqrstuvwxyz"

# A value that would clearly identify a test session if it ever leaked into the
# shared log. Used in every URL that carries business/query fields.
TEST_SESSION_TOKEN = "test-session-abcdef-123456"


# ---------------------------------------------------------------------------
# Pure redaction / classification logic (no database).
# ---------------------------------------------------------------------------


class TestRedaction:
    def test_query_values_are_redacted_but_names_kept(self):
        redacted = diag.redact_redirect_uri(
            f"https://rp.example.com/cb?tenant=acme&session={TEST_SESSION_TOKEN}"
        )
        assert "acme" not in redacted
        assert TEST_SESSION_TOKEN not in redacted
        assert "tenant=[REDACTED]" in redacted
        assert "session=[REDACTED]" in redacted

    def test_fragment_is_removed_entirely(self):
        redacted = diag.redact_redirect_uri(f"https://rp.example.com/cb#token={TEST_SESSION_TOKEN}")
        assert TEST_SESSION_TOKEN not in redacted
        assert "#" not in redacted

    def test_userinfo_is_removed(self):
        redacted = diag.redact_redirect_uri(f"https://user:{TEST_SESSION_TOKEN}@rp.example.com/cb")
        assert TEST_SESSION_TOKEN not in redacted
        assert "user" not in redacted
        assert redacted == "https://rp.example.com/cb"

    def test_structural_components_are_kept(self):
        redacted = diag.redact_redirect_uri("http://127.0.0.1:8000/callback?code=secretvalue")
        assert redacted.startswith("http://127.0.0.1:8000/callback?")
        assert "code=[REDACTED]" in redacted
        assert "secretvalue" not in redacted

    def test_private_use_scheme_is_handled(self):
        redacted = diag.redact_redirect_uri(f"com.example.app:/oauth2redirect?session={TEST_SESSION_TOKEN}")
        assert redacted.startswith("com.example.app:/oauth2redirect")
        assert TEST_SESSION_TOKEN not in redacted

    def test_empty_uri(self):
        assert diag.redact_redirect_uri("") == ""
        assert diag.redact_redirect_uri(None) == ""


CATEGORY_CASES = [
    ("https://example.com/cb#frag", ["https://example.com/cb"], diag.CATEGORY_FRAGMENT_PRESENT),
    ("https://evil@example.com/cb", ["https://example.com/cb"], diag.CATEGORY_USERINFO_PRESENT),
    ("http://example.com/cb", ["https://example.com/cb"], diag.CATEGORY_SCHEME_MISMATCH),
    ("https://other.com/cb", ["https://example.com/cb"], diag.CATEGORY_HOST_MISMATCH),
    ("https://example.com:8443/cb", ["https://example.com/cb"], diag.CATEGORY_PORT_MISMATCH),
    ("https://example.com/other", ["https://example.com/cb"], diag.CATEGORY_PATH_MISMATCH),
    ("https://example.com/cb?a=2", ["https://example.com/cb?a=1"], diag.CATEGORY_QUERY_MISMATCH),
    ("https://example.com/cb?a=1", ["https://example.com/cb"], diag.CATEGORY_QUERY_MISMATCH),
]


@pytest.mark.parametrize("uri,registered,expected_category", CATEGORY_CASES)
def test_categorize_mismatch_maps_reasons(uri, registered, expected_category):
    _allowed, reasons = check_redirect_to_uri_allowed(uri, registered)
    assert diag.categorize_mismatch(reasons, uri) == expected_category


def test_categorize_no_registered_uris_is_unregistered():
    _allowed, reasons = check_redirect_to_uri_allowed("https://example.com/cb", [])
    assert diag.categorize_mismatch(reasons, "https://example.com/cb") == diag.CATEGORY_UNREGISTERED_URI


def test_categorize_self_rejection_takes_precedence():
    # The fragment rejection is a None-candidate reason and must win over the
    # per-candidate reasons even when a registered URI also differs.
    _allowed, reasons = check_redirect_to_uri_allowed(
        "https://example.com/cb#f", ["http://example.com/other"]
    )
    assert diag.categorize_mismatch(reasons, "https://example.com/cb#f") == diag.CATEGORY_FRAGMENT_PRESENT


# ---------------------------------------------------------------------------
# Recording behaviour and the two disclosure tiers.
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("oauth2_settings")
class TestRecording(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.owner = UserModel.objects.create_user("owner", "owner@example.com", "123456")
        cls.other = UserModel.objects.create_user("other", "other@example.com", "123456")
        cls.application = Application.objects.create(
            name="Two callbacks",
            # The two approved callbacks used for acceptance.
            redirect_uris="http://127.0.0.1:8000/callback https://rp.example.com/callback",
            user=cls.owner,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            client_secret=CLEARTEXT_SECRET,
        )

    def setUp(self):
        self.oauth2_settings.ALLOWED_REDIRECT_URI_SCHEMES = ["http", "https"]
        self.oauth2_settings.PKCE_REQUIRED = False
        self.oauth2_settings.REDIRECT_URI_MISMATCH_DIAGNOSTICS_ENABLED = True

    def test_disabled_by_default_records_nothing(self):
        self.oauth2_settings.REDIRECT_URI_MISMATCH_DIAGNOSTICS_ENABLED = False
        assert not self.application.redirect_uri_allowed(
            "http://127.0.0.1:8000/elsewhere", stage=diag.STAGE_AUTHORIZATION
        )
        assert Diagnostic.objects.count() == 0

    def test_recording_stores_public_and_private_tiers(self):
        hostile = f"http://127.0.0.1:8000/elsewhere?session={TEST_SESSION_TOKEN}"
        assert not self.application.redirect_uri_allowed(hostile, stage=diag.STAGE_AUTHORIZATION)

        diagnostic = Diagnostic.objects.get()
        # Public tier.
        assert diagnostic.stage == diag.STAGE_AUTHORIZATION
        assert diagnostic.failure_category == diag.CATEGORY_PATH_MISMATCH
        assert diagnostic.application_id == self.application.pk
        assert diagnostic.client_id == self.application.client_id
        assert TEST_SESSION_TOKEN not in diagnostic.redacted_uri
        assert "session=[REDACTED]" in diagnostic.redacted_uri
        # Private tier keeps the full detail for the owner.
        assert diagnostic.requested_uri == hostile
        assert diagnostic.reasons

    def test_shared_logger_receives_only_public_fields(self):
        hostile = f"https://rp.example.com/other?session={TEST_SESSION_TOKEN}"
        with self.assertLogs("oauth2_provider.redirect_mismatch", level="WARNING") as captured:
            assert not self.application.redirect_uri_allowed(hostile, stage=diag.STAGE_AUTHORIZATION)

        message = "\n".join(captured.output)
        # The first registered callback is plain HTTP, so the scheme differs first;
        # the category stays a stable, value-free label either way.
        assert "category=" + diag.CATEGORY_SCHEME_MISMATCH in message
        assert "stage=authorization" in message
        assert self.application.client_id in message
        # No business value, no raw query string, and no registered-URI detail in
        # the shared line. The structural scheme/host/path are intentionally kept.
        assert TEST_SESSION_TOKEN not in message
        assert "session=test-session" not in message
        assert "path differs" not in message

    def test_shared_logger_not_used_when_disabled(self):
        self.oauth2_settings.REDIRECT_URI_MISMATCH_DIAGNOSTICS_ENABLED = False
        with self.assertNoLogs("oauth2_provider.redirect_mismatch", level="WARNING"):
            self.application.redirect_uri_allowed(
                "http://127.0.0.1:8000/elsewhere", stage=diag.STAGE_AUTHORIZATION
            )

    def test_debug_logger_still_carries_full_detail(self):
        # The pre-existing developer DEBUG contract is unchanged alongside the new tier.
        hostile = f"http://127.0.0.1:8000/elsewhere?session={TEST_SESSION_TOKEN}"
        with self.assertLogs("oauth2_provider", level="DEBUG") as captured:
            self.application.redirect_uri_allowed(hostile, stage=diag.STAGE_AUTHORIZATION)
        assert "path differs" in "\n".join(captured.output)

    def test_matching_uri_records_nothing(self):
        assert self.application.redirect_uri_allowed(
            "http://127.0.0.1:8000/callback", stage=diag.STAGE_AUTHORIZATION
        )
        assert Diagnostic.objects.count() == 0

    def test_recording_failure_does_not_break_matching(self):
        def boom(*args, **kwargs):
            raise RuntimeError("store unavailable")

        with mock.patch.object(Diagnostic.objects, "create", boom):
            # The verdict still comes back correctly even if diagnostics cannot persist.
            assert not self.application.redirect_uri_allowed(
                "http://127.0.0.1:8000/elsewhere", stage=diag.STAGE_AUTHORIZATION
            )


# ---------------------------------------------------------------------------
# End-to-end acceptance: real authorization and token responses.
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("oauth2_settings")
class TestEndToEndAcceptance(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.owner = UserModel.objects.create_user("owner", "owner@example.com", "123456")
        cls.other = UserModel.objects.create_user("other", "other@example.com", "123456")
        cls.application = Application.objects.create(
            name="Acceptance app",
            # Two approved callbacks.
            redirect_uris="http://127.0.0.1:8000/callback https://rp.example.com/callback",
            user=cls.owner,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            client_secret=CLEARTEXT_SECRET,
        )

    def setUp(self):
        self.oauth2_settings.ALLOWED_REDIRECT_URI_SCHEMES = ["http", "https"]
        self.oauth2_settings.PKCE_REQUIRED = False
        self.oauth2_settings.REDIRECT_URI_MISMATCH_DIAGNOSTICS_ENABLED = True
        self.client.login(username="owner", password="123456")

    # Local addresses that are well-formed but match neither registered callback.
    # Note: RFC 8252 lets a loopback IP redirect use *any* port, so a port change
    # alone matches; these vary a component that still fails the exact match.
    LOCAL_MISMATCH_URIS = [
        "http://127.0.0.1:8000/elsewhere",  # same loopback origin, different path
        "http://localhost:8000/callback",  # localhost is not the registered IP literal
        "http://127.0.0.1:8000/callback/nested",  # extra path segment
    ]

    def test_authorization_mismatch_is_diagnosed_and_not_leaked(self):
        for uri in self.LOCAL_MISMATCH_URIS:
            hostile = f"{uri}?session={TEST_SESSION_TOKEN}"
            with self.assertLogs("oauth2_provider.redirect_mismatch", level="WARNING"):
                response = self.client.get(
                    reverse("oauth2_provider:authorize"),
                    {
                        "client_id": self.application.client_id,
                        "response_type": "code",
                        "state": "state",
                        "scope": "read write",
                        "redirect_uri": hostile,
                    },
                )
            # Real authorization response: a fatal 400, never a redirect to the bad URI.
            assert response.status_code == 400
            body = response.content.decode()
            assert TEST_SESSION_TOKEN not in body
            for registered in self.application.redirect_uris.split():
                assert registered not in body

        assert Diagnostic.objects.filter(stage=diag.STAGE_AUTHORIZATION).count() == len(
            self.LOCAL_MISMATCH_URIS
        )
        # No business value may be stored in the public column.
        assert not Diagnostic.objects.exclude(redacted_uri__contains="[REDACTED]").exists()
        assert not Diagnostic.objects.filter(redacted_uri__contains=TEST_SESSION_TOKEN).exists()

    def _get_authorization_code(self):
        response = self.client.post(
            reverse("oauth2_provider:authorize"),
            {
                "client_id": self.application.client_id,
                "state": "state",
                "scope": "read write",
                "redirect_uri": "http://127.0.0.1:8000/callback",
                "response_type": "code",
                "allow": True,
            },
        )
        return parse_qs(urlparse(response["Location"]).query)["code"].pop()

    def test_token_stage_mismatch_is_diagnosed(self):
        code = self._get_authorization_code()
        hostile = f"http://127.0.0.1:8000/elsewhere?session={TEST_SESSION_TOKEN}"
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)
        with self.assertLogs("oauth2_provider.redirect_mismatch", level="WARNING"):
            response = post_form(
                self.client,
                reverse("oauth2_provider:token"),
                data={"grant_type": "authorization_code", "code": code, "redirect_uri": hostile},
                **auth_headers,
            )
        assert response.status_code == 400
        assert TEST_SESSION_TOKEN not in response.content.decode()

        token_diag = Diagnostic.objects.get(stage=diag.STAGE_TOKEN)
        assert token_diag.requested_uri == hostile
        assert TEST_SESSION_TOKEN not in token_diag.redacted_uri

    def test_happy_path_issues_code_and_records_no_mismatch(self):
        response = self.client.post(
            reverse("oauth2_provider:authorize"),
            {
                "client_id": self.application.client_id,
                "state": "state",
                "scope": "read write",
                "redirect_uri": "https://rp.example.com/callback",
                "response_type": "code",
                "allow": True,
            },
        )
        assert response.status_code == 302
        assert urlparse(response["Location"]).netloc == "rp.example.com"
        assert Diagnostic.objects.count() == 0


# ---------------------------------------------------------------------------
# Admin (owner) disclosure surface.
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("oauth2_settings")
class TestOwnerDiagnosticsView(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.owner = UserModel.objects.create_user("owner2", "owner2@example.com", "123456")
        cls.other = UserModel.objects.create_user("other2", "other2@example.com", "123456")
        cls.application = Application.objects.create(
            name="Owned app",
            redirect_uris="http://127.0.0.1:8000/callback",
            user=cls.owner,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
        )

    def setUp(self):
        self.oauth2_settings.REDIRECT_URI_MISMATCH_DIAGNOSTICS_ENABLED = True
        self.url = reverse("oauth2_provider:redirect-diagnostics", args=[self.application.pk])

    def _make_diagnostic(self):
        hostile = f"http://127.0.0.1:8000/elsewhere?session={TEST_SESSION_TOKEN}"
        self.application.redirect_uri_allowed(hostile, stage=diag.STAGE_AUTHORIZATION)

    def test_anonymous_user_is_redirected_to_login(self):
        response = self.client.get(self.url)
        # LoginRequiredMixin redirects anonymous users to the login URL rather
        # than rendering any diagnostic data.
        assert response.status_code == 302
        assert "login" in response["Location"]

    def test_non_owner_cannot_read_diagnostics(self):
        self.client.login(username="other2", password="123456")
        response = self.client.get(self.url)
        assert response.status_code == 404

    def test_owner_sees_full_detail(self):
        self._make_diagnostic()
        self.client.login(username="owner2", password="123456")
        response = self.client.get(self.url)
        assert response.status_code == 200
        body = response.content.decode()
        # The owner-only tier discloses the full requested URI and reasons.
        assert TEST_SESSION_TOKEN in body
        assert "path differs" in body
        # And the public redacted form is shown too.
        assert "[REDACTED]" in body

    def test_owner_view_renders_with_no_events(self):
        self.client.login(username="owner2", password="123456")
        response = self.client.get(self.url)
        assert response.status_code == 200
