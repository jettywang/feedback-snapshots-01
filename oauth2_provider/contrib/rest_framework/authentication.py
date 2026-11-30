from collections import OrderedDict

from django.core.exceptions import ImproperlyConfigured, SuspiciousOperation
from rest_framework.authentication import BaseAuthentication

from ...core.backends_oauthlib import get_oauthlib_core
from ...core.protected_resources import resolve_resource_metadata_url
from ...resource_server.www_authenticate import build_bearer_challenge
from ...settings import oauth2_settings


class OAuth2Authentication(BaseAuthentication):
    """
    OAuth 2 authentication backend using `django-oauth-toolkit`
    """

    www_authenticate_realm = "api"

    def _dict_to_string(self, my_dict):
        """
        Return a string of comma-separated key-value pairs (e.g. k="v",k2="v2").
        """
        return ",".join(['{k}="{v}"'.format(k=k, v=v) for k, v in my_dict.items()])

    def authenticate(self, request):
        """
        Returns two-tuple of (user, token) if authentication succeeds,
        or None otherwise.
        """
        if request is None:
            return None
        oauthlib_core = get_oauthlib_core()
        try:
            valid, r = oauthlib_core.verify_request(request, scopes=[])
        except ValueError as error:
            if str(error) == "Invalid hex encoding in query string.":
                raise SuspiciousOperation(error)
            raise
        else:
            if valid:
                return r.user, r.access_token
        request.oauth2_error = getattr(r, "oauth2_error", {})
        return None

    def authenticate_header(self, request):
        """
        Bearer is the only finalized type currently
        """
        www_authenticate_attributes = OrderedDict(
            [
                ("realm", self.www_authenticate_realm),
            ]
        )
        oauth2_error = getattr(request, "oauth2_error", {})
        www_authenticate_attributes.update(oauth2_error)
        return "Bearer {attributes}".format(
            attributes=self._dict_to_string(www_authenticate_attributes),
        )


class OAuth2ProtectedResourceAuthentication(OAuth2Authentication):
    """
    RFC 9728 variant of :class:`OAuth2Authentication`.

    Adds a ``resource_metadata`` parameter to the ``WWW-Authenticate`` challenge,
    pointing clients at this server's protected-resource metadata document
    (``/.well-known/oauth-protected-resource``). Opt in by listing this class in a
    view's ``authentication_classes``; the base ``OAuth2Authentication`` challenge is
    left unchanged.

    Set ``resource_metadata_url`` (or override :meth:`get_resource_metadata_url`) to
    advertise a specific metadata document — e.g. the RFC 9728 path-component form
    for a path-based/multi-tenant resource — instead of the root route.

    Set ``resource_identifier`` (or override :meth:`get_resource_identifier`) to name
    the approved RFC 9728 resource the view serves; its own metadata document is
    then advertised. An explicit ``resource_metadata_url`` still wins.
    """

    resource_metadata_url = None
    resource_identifier = None

    def get_resource_identifier(self):
        """The approved public identifier of the resource this view serves."""
        return self.resource_identifier

    def get_resource_metadata_url(self, request):
        """URL advertised in ``resource_metadata`` (``None`` uses the default route)."""
        return self.resource_metadata_url

    def authenticate(self, request):
        result = super().authenticate(request)
        if result is None:
            return None
        user, token = result
        identifier = self.get_resource_identifier()
        if (
            identifier is not None
            and getattr(token, "resource", None)
            and not token.allows_audience(identifier)
        ):
            request.oauth2_error = {
                "error": "invalid_token",
                "error_description": "The access token is not valid for this resource.",
            }
            return None
        return result

    def authenticate_header(self, request):
        # Delegate to the shared builder so every Bearer challenge is rendered
        # consistently and with proper quoted-string escaping. It appends
        # ``resource_metadata`` only when a URL is available.
        oauth2_error = getattr(request, "oauth2_error", {})
        url = self.get_resource_metadata_url(request)
        extra = {}
        if url is not None:
            extra["resource_metadata_url"] = url
        else:
            identifier = self.get_resource_identifier()
            if identifier is not None:
                if identifier not in oauth2_settings.protected_resources:
                    raise ImproperlyConfigured(
                        f"This authenticator names {identifier!r}, which is not in "
                        "OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES']. Add the identifier "
                        "there so the resource is approved, or remove resource_identifier."
                    )
                extra["resource_metadata_url"] = resolve_resource_metadata_url(identifier)
        return build_bearer_challenge(
            request, oauth2_error=oauth2_error, realm=self.www_authenticate_realm, **extra
        )
