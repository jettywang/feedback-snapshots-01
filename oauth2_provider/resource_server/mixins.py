"""Resource-server view mixins.

``ResourceServerViewMixin`` verifies protected-resource requests (bearer token or
client authentication) and produces the unauthenticated response; the concrete
mixins below layer scope handling and RFC 9728 metadata advertisement on top. All
build on the shared :class:`oauth2_provider.core.views.OAuthLibCoreMixin`.
"""

from django.core.exceptions import ImproperlyConfigured, SuspiciousOperation
from django.http import HttpResponse, HttpResponseForbidden

from oauth2_provider.core.protected_resources import resolve_resource_metadata_url
from oauth2_provider.core.scopes import get_scopes_backend
from oauth2_provider.core.views import OAuthLibCoreMixin
from oauth2_provider.resource_server.www_authenticate import build_bearer_challenge, challenge_status
from oauth2_provider.settings import oauth2_settings


SAFE_HTTP_METHODS = ["GET", "HEAD", "OPTIONS"]


class ResourceServerViewMixin(OAuthLibCoreMixin):
    """Resource-server request verification.

    Wraps the oauthlib ``Server`` to verify a bearer-token (or client-authenticated)
    protected-resource request, and defines the hook that produces the response
    returned when that verification fails.
    """

    def get_resource_identifier(self):
        """The approved public identifier of the protected resource this view serves.

        ``None`` (the default) keeps the historical behaviour: the view does not
        claim a specific RFC 9728 resource. A metadata-advertising view overrides
        this to bind its challenge (and its configuration validation) to one.
        """
        return None

    def validate_resource_configuration(self):
        """Fail loudly when the view names a resource an administrator did not approve.

        A view that claims a resource identifier must find it in
        ``OAUTH2_PROTECTED_RESOURCES``. Without this, a typo would silently advertise
        a metadata URL that 404s and point clients at an unapproved authorization
        server. Views that name no resource are untouched, so existing deployments
        without per-resource metadata keep working.
        """
        identifier = self.get_resource_identifier()
        if identifier is None:
            return
        registered = oauth2_settings.protected_resources
        if identifier not in registered:
            raise ImproperlyConfigured(
                f"This protected-resource view names {identifier!r}, which is not in "
                "OAUTH2_PROVIDER['OAUTH2_PROTECTED_RESOURCES']. Add the identifier there "
                "(with its authorization_servers/scopes overrides) so the resource is "
                "approved, or remove the view's resource_identifier."
            )

    def verify_request(self, request):
        """
        A wrapper method that calls verify_request on `server_class` instance.

        :param request: The current django.http.HttpRequest object
        """
        self.validate_resource_configuration()
        core = self.get_oauthlib_core()

        try:
            valid, oauthlib_request = core.verify_request(request, scopes=self.get_scopes())
        except ValueError as error:
            if str(error) == "Invalid hex encoding in query string.":
                raise SuspiciousOperation(error)
            else:
                raise
        if valid and self.resource_audience_mismatch(oauthlib_request):
            return False, oauthlib_request
        return valid, oauthlib_request

    def resource_audience_mismatch(self, oauthlib_request):
        """Whether a valid token is audience-bound to a *different* protected resource.

        The validator compares the token's RFC 8707 audiences against the request URI
        it was given, but a mount's approved identifier need not mirror that URL (a
        gateway or tenant path, say). Binding success to the view's identifier makes
        the acceptance explicit: a token issued for mount A must not open mount B.
        Unrestricted tokens (no resource indicators) keep working, matching
        :meth:`AccessToken.allows_audience`.
        """
        identifier = self.get_resource_identifier()
        if identifier is None:
            return False
        access_token = getattr(oauthlib_request, "access_token", None)
        if access_token is None or not access_token.resource:
            return False
        if access_token.allows_audience(identifier):
            return False
        oauthlib_request.oauth2_error = {
            "error": "invalid_token",
            "error_description": "The access token is not valid for this resource.",
        }
        return True

    def authenticate_client(self, request):
        """Returns a boolean representing if client is authenticated with client credentials
        method. Returns `True` if authenticated.

        :param request: The current django.http.HttpRequest object
        """
        core = self.get_oauthlib_core()
        return core.authenticate_client(request)

    def unauthenticated_response(self, request, oauthlib_request=None):
        """Response returned when a protected resource request fails authentication.

        Defaults to a bare ``403 Forbidden`` (the historical behaviour).
        :class:`ProtectedResourceMetadataMixin` overrides this to return an RFC 6750
        ``401`` carrying an RFC 9728 ``WWW-Authenticate`` challenge.

        :param oauthlib_request: the oauthlib request produced by ``verify_request``,
            carrying any ``oauth2_error`` detail (``None`` for client-auth failures).
        """
        return HttpResponseForbidden()


class ScopedResourceMixin:
    """
    Helper mixin that implements "scopes handling" behaviour
    """

    required_scopes = None

    def get_scopes(self, *args, **kwargs):
        """
        Return the scopes needed to access the resource

        :param args: Support scopes injections from the outside (not yet implemented)
        """
        if self.required_scopes is None:
            raise ImproperlyConfigured(
                "ProtectedResourceMixin requires either a definition of 'required_scopes'"
                " or an implementation of 'get_scopes()'"
            )
        else:
            return self.required_scopes


class ProtectedResourceMixin(ResourceServerViewMixin):
    """
    Helper mixin that implements OAuth2 protection on request dispatch,
    specially useful for Django Generic Views
    """

    def dispatch(self, request, *args, **kwargs):
        # let preflight OPTIONS requests pass
        if request.method.upper() == "OPTIONS":
            return super().dispatch(request, *args, **kwargs)

        # check if the request is valid and the protected resource may be accessed
        valid, r = self.verify_request(request)
        if valid:
            request.resource_owner = r.user
            return super().dispatch(request, *args, **kwargs)
        else:
            return self.unauthenticated_response(request, r)


class ReadWriteScopedResourceMixin(ScopedResourceMixin, ResourceServerViewMixin):
    """
    Helper mixin that implements "read and write scopes" behavior
    """

    required_scopes = []
    read_write_scope = None

    def __new__(cls, *args, **kwargs):
        provided_scopes = get_scopes_backend().get_all_scopes()
        read_write_scopes = [oauth2_settings.READ_SCOPE, oauth2_settings.WRITE_SCOPE]

        if not set(read_write_scopes).issubset(set(provided_scopes)):
            raise ImproperlyConfigured(
                "ReadWriteScopedResourceMixin requires following scopes {}"
                ' to be in OAUTH2_PROVIDER["SCOPES"] list in settings'.format(read_write_scopes)
            )

        # This __new__ exists only to run the validation above; it
        # constructs no state of its own, so it must forward nothing to
        # the next __new__ in the MRO. Because we override __new__,
        # object.__new__() rejects any extra positional/keyword argument
        # outright ("takes exactly one argument"), so forwarding them
        # breaks instantiation for any view mixing this in that is
        # constructed with arguments -- e.g. DRF's cls(**initkwargs).
        # See GH #694.
        return super().__new__(cls)

    def dispatch(self, request, *args, **kwargs):
        if request.method.upper() in SAFE_HTTP_METHODS:
            self.read_write_scope = oauth2_settings.READ_SCOPE
        else:
            self.read_write_scope = oauth2_settings.WRITE_SCOPE

        return super().dispatch(request, *args, **kwargs)

    def get_scopes(self, *args, **kwargs):
        scopes = super().get_scopes(*args, **kwargs)

        # this returns a copy so that self.required_scopes is not modified
        return scopes + [self.read_write_scope]


class ClientProtectedResourceMixin(ResourceServerViewMixin):
    """Mixin for protecting resources with client authentication as mentioned in rfc:`3.2.1`
    This involves authenticating with any of: HTTP Basic Auth, Client Credentials and
    Access token in that order. Breaks off after first validation.
    """

    def dispatch(self, request, *args, **kwargs):
        # let preflight OPTIONS requests pass
        if request.method.upper() == "OPTIONS":
            return super().dispatch(request, *args, **kwargs)
        # Validate either with HTTP basic or client creds in request body.
        # TODO: Restrict to POST.
        valid = self.authenticate_client(request)
        if not valid:
            # Alternatively allow access tokens
            # check if the request is valid and the protected resource may be accessed
            valid, r = self.verify_request(request)
            if valid:
                request.resource_owner = r.user
                return super().dispatch(request, *args, **kwargs)
            return self.unauthenticated_response(request, r)
        else:
            return super().dispatch(request, *args, **kwargs)


class ProtectedResourceMetadataMixin(ResourceServerViewMixin):
    """RFC 9728 opt-in: advertise protected-resource metadata on auth failure.

    Mix this in *before* a protected-resource view/mixin
    (:class:`ProtectedResourceMixin`, :class:`ClientProtectedResourceMixin`, …) to
    replace the default bare ``403 Forbidden`` denial with a response carrying a
    ``WWW-Authenticate: Bearer`` challenge and the RFC 9728 ``resource_metadata``
    parameter pointing at ``/.well-known/oauth-protected-resource``. Per RFC 6750
    the status is ``401 Unauthorized`` for a missing/invalid token and ``403
    Forbidden`` for ``insufficient_scope``. Opting in explicitly (rather than via a
    global flag) keeps the default views' behaviour unchanged.

    It subclasses :class:`ResourceServerViewMixin` so that its ``unauthenticated_response``
    is an unambiguous override of the base hook (rather than a value from an
    unrelated base class) when combined with a protected-resource view/mixin.

    Set ``www_authenticate_realm`` to advertise a realm in the challenge.

    The metadata document a challenge advertises is, in order of precedence:

    1. ``resource_metadata_url`` / :meth:`get_resource_metadata_url`, when set (an
       explicit URL always wins, including the legacy ``None`` opt-out);
    2. the document derived from ``resource_identifier`` (or
       :meth:`get_resource_identifier`), so a view bound to an approved RFC 9728
       resource advertises *that* resource's well-known URL (RFC 9728 section 3),
       which is what makes several mounts discover different authorization servers;
    3. this server's root ``/.well-known/oauth-protected-resource`` route.
    """

    www_authenticate_realm = None
    resource_metadata_url = None
    resource_identifier = None

    def get_resource_identifier(self):
        """The approved public identifier of the resource this view serves.

        Used to derive the advertised metadata document. Override it (or set the
        class attribute) when one view class serves several approved resources,
        e.g. by reading a path parameter or tenant from the request.
        """
        return self.resource_identifier

    def get_resource_metadata_url(self, request):
        """URL advertised in ``resource_metadata`` (``None`` uses the default route)."""
        return self.resource_metadata_url

    def unauthenticated_response(self, request, oauthlib_request=None):
        oauth2_error = getattr(oauthlib_request, "oauth2_error", None)
        url = self.get_resource_metadata_url(request)
        identifier = self.get_resource_identifier()
        extra = {}
        if url is not None:
            extra["resource_metadata_url"] = url
        elif identifier is not None:
            extra["resource_metadata_url"] = resolve_resource_metadata_url(identifier)
        challenge = build_bearer_challenge(
            request, oauth2_error=oauth2_error, realm=self.www_authenticate_realm, **extra
        )
        # RFC 6750: insufficient_scope is a 403, other Bearer errors a 401.
        response = HttpResponse(status=challenge_status(oauth2_error))
        response["WWW-Authenticate"] = challenge
        return response
