"""Unit coverage for the administrator-approved protected-resource registry."""

import pytest
from django.core.exceptions import ImproperlyConfigured
from django.test import RequestFactory

from oauth2_provider.core.protected_resources import (
    ProtectedResource,
    is_protected_resource_identifier,
    parse_protected_resources,
    protected_resource_metadata_url,
)
from oauth2_provider.resource_server.www_authenticate import build_bearer_challenge

from .common_testing import OAuth2ProviderTestCase as TestCase


class TestProtectedResourceMetadataURL:
    @pytest.mark.parametrize(
        "identifier, expected",
        [
            (
                "https://api.example.com",
                "https://api.example.com/.well-known/oauth-protected-resource",
            ),
            (
                "https://api.example.com/",
                "https://api.example.com/.well-known/oauth-protected-resource",
            ),
            (
                "https://api.example.com/v1",
                "https://api.example.com/.well-known/oauth-protected-resource/v1",
            ),
            (
                "https://api.example.com/v1/",
                "https://api.example.com/.well-known/oauth-protected-resource/v1",
            ),
            (
                "https://api.example.com/v1/resource",
                "https://api.example.com/.well-known/oauth-protected-resource/v1/resource",
            ),
            (
                "https://api.example.com/v1?tenant=a",
                "https://api.example.com/.well-known/oauth-protected-resource/v1?tenant=a",
            ),
        ],
    )
    def test_rfc9728_derivation(self, identifier, expected):
        assert protected_resource_metadata_url(identifier) == expected

    @pytest.mark.parametrize(
        "identifier",
        [
            "api.example.com/v1",
            "/v1",
            "ftp://api.example.com",
            "https://user:pass@api.example.com",
            "https://api.example.com/v1#frag",
            "",
            None,
        ],
    )
    def test_invalid_identifiers_raise(self, identifier):
        assert is_protected_resource_identifier(identifier) is False
        with pytest.raises(ImproperlyConfigured):
            protected_resource_metadata_url(identifier)


class TestParseProtectedResources:
    def test_empty_setting_is_no_registry(self):
        assert parse_protected_resources(None) == {}
        assert parse_protected_resources({}) == {}

    def test_full_entry(self):
        registry = parse_protected_resources(
            {
                "https://api.example.com/v1": {
                    "authorization_servers": ["https://as.example.com"],
                    "scopes_supported": ["read", "write"],
                    "resource_name": "Example",
                    "resource_documentation": "https://docs.example.com",
                    "resource_policy_uri": "https://example.com/policy",
                    "resource_tos_uri": "https://example.com/tos",
                }
            }
        )
        assert registry == {
            "https://api.example.com/v1": ProtectedResource(
                identifier="https://api.example.com/v1",
                authorization_servers=("https://as.example.com",),
                scopes_supported=("read", "write"),
                resource_name="Example",
                resource_documentation="https://docs.example.com",
                resource_policy_uri="https://example.com/policy",
                resource_tos_uri="https://example.com/tos",
            )
        }

    def test_minimal_entry_uses_none_for_scopes(self):
        resource = parse_protected_resources({"https://api.example.com": {}})["https://api.example.com"]
        # None means "fall back to the server-wide scopes"; () means "advertise none".
        assert resource.scopes_supported is None
        assert resource.authorization_servers == ()

    def test_empty_scopes_list_is_preserved(self):
        resource = parse_protected_resources({"https://api.example.com": {"scopes_supported": []}})[
            "https://api.example.com"
        ]
        assert resource.scopes_supported == ()

    @pytest.mark.parametrize(
        "raw, match",
        [
            (["https://api.example.com"], "must be a mapping"),
            ({"not-a-url": {}}, "invalid resource identifier"),
            ({"https://api.example.com": []}, "must be a dict"),
            ({"https://api.example.com": {"scope": ["read"]}}, "unknown option"),
            (
                {"https://api.example.com": {"authorization_servers": "https://as.example.com"}},
                "must be a list",
            ),
            (
                {"https://api.example.com": {"authorization_servers": ["not-a-url"]}},
                "not an absolute",
            ),
            (
                {"https://api.example.com": {"scopes_supported": ["read write"]}},
                "without whitespace",
            ),
            (
                {"https://api.example.com": {"resource_name": 3}},
                "must be a string",
            ),
        ],
    )
    def test_malformed_registry_raises_configuration_error(self, raw, match):
        with pytest.raises(ImproperlyConfigured, match=match):
            parse_protected_resources(raw)


@pytest.mark.usefixtures("oauth2_settings")
class TestChallengeResourceIdentifier(TestCase):
    def setUp(self):
        self.request = RequestFactory().get("/whatever")

    def test_identifier_derives_the_advertised_document(self):
        challenge = build_bearer_challenge(self.request, resource_identifier="https://api.example.com/v1")
        assert (
            'resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1"' in challenge
        )

    def test_explicit_url_wins_over_identifier(self):
        challenge = build_bearer_challenge(
            self.request,
            resource_identifier="https://api.example.com/v1",
            resource_metadata_url="https://explicit.example.com/meta",
        )
        assert 'resource_metadata="https://explicit.example.com/meta"' in challenge
        assert "/.well-known/oauth-protected-resource/v1" not in challenge

    def test_default_route_when_no_identifier(self):
        challenge = build_bearer_challenge(self.request)
        assert 'resource_metadata="http://testserver/o/.well-known/oauth-protected-resource"' in challenge
