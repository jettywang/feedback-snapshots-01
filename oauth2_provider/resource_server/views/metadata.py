"""Resource-server metadata (RFC 9728 Protected Resource Metadata)."""

from django.http import Http404, JsonResponse
from django.utils.decorators import method_decorator
from django.views.generic import View

from oauth2_provider.core.compat import login_not_required
from oauth2_provider.core.protected_resources import WELL_KNOWN_PATH
from oauth2_provider.settings import oauth2_settings


@method_decorator(login_not_required, name="dispatch")
class OAuthProtectedResourceMetadataView(View):
    """
    View for RFC 9728 OAuth 2.0 Protected Resource Metadata.
    https://www.rfc-editor.org/rfc/rfc9728

    Publishes the protected resource's metadata document at
    ``/.well-known/oauth-protected-resource`` so clients can discover which
    authorization server(s) issue tokens for it, the scopes and bearer methods it
    accepts, and human-readable details. The endpoint is always available,
    regardless of whether OIDC is enabled.

    Every advertised value is produced by a ``get_*`` method that defaults to the
    approved resource named by the identifier (``OAUTH2_PROTECTED_RESOURCES``) and,
    for values it does not override, to the corresponding
    ``OAUTH2_PROTECTED_RESOURCE_*`` setting. A subclass can still override any of
    them to customise per resource.

    When ``OAUTH2_PROTECTED_RESOURCES`` is configured, only the approved resources
    are published: a path-component document is served only for an identifier in the
    registry, and any other path is a ``404``, so the server cannot be made to
    publish a document about a resource an administrator did not approve. Each
    ``resource`` value is the registered identifier verbatim, which is what RFC 9728
    section 3.3 requires of the document fetched at that resource's well-known URL.
    """

    def get_protected_resource(self, request):
        """The approved :class:`ProtectedResource` this request addresses, if any."""
        return oauth2_settings.get_protected_resource(self.get_resource(request))

    def get_resource(self, request):
        """The REQUIRED ``resource`` identifier for this protected resource.

        A registered identifier is returned verbatim. Otherwise the legacy
        ``OAUTH2_PROTECTED_RESOURCE_IDENTIFIER`` setting, or the identifier derived
        from the request path, is used.
        """
        registered = oauth2_settings.protected_resources
        if registered:
            identifier = self._registered_identifier(request, registered)
            if identifier is None:
                raise Http404("No approved protected resource at this path.")
            return identifier
        return oauth2_settings.oauth2_resource_identifier(request)

    def _registered_identifier(self, request, registered):
        """Map the request path to an approved identifier, or ``None``."""
        abs_url = request.build_absolute_uri(request.path)
        base, marker, suffix = abs_url.partition(WELL_KNOWN_PATH)
        if not marker:
            return None
        suffix = suffix.strip("/")
        candidate = f"{base}/{suffix}" if suffix else base
        if candidate in registered:
            return candidate
        # A registry entry may include a query component, which the well-known URL
        # keeps in its query string rather than its path.
        if request.META.get("QUERY_STRING"):
            with_query = f"{candidate}?{request.META['QUERY_STRING']}"
            if with_query in registered:
                return with_query
        return None

    def get_authorization_servers(self, request):
        """The ``authorization_servers`` list (omitted from the document when empty)."""
        resource = self.get_protected_resource(request)
        if resource is not None and resource.authorization_servers:
            return list(resource.authorization_servers)
        return oauth2_settings.oauth2_resource_authorization_servers(request)

    def get_scopes_supported(self):
        """The ``scopes_supported`` list.

        A registered resource may advertise its own scopes (an empty list is a valid
        response and omits the field); otherwise the configured scopes backend is used.
        """
        resource = self.get_protected_resource(self.request)
        if resource is not None and resource.scopes_supported is not None:
            return list(resource.scopes_supported)
        scopes_class = oauth2_settings.SCOPES_BACKEND_CLASS
        scopes = scopes_class()
        return sorted(scopes.get_available_scopes())

    def get_bearer_methods_supported(self):
        """The ``bearer_methods_supported`` list."""
        return oauth2_settings.OAUTH2_PROTECTED_RESOURCE_BEARER_METHODS_SUPPORTED

    def get_resource_name(self):
        """Human-readable ``resource_name`` (omitted when empty)."""
        resource = self.get_protected_resource(self.request)
        if resource is not None and resource.resource_name:
            return resource.resource_name
        return oauth2_settings.OAUTH2_PROTECTED_RESOURCE_NAME

    def get_resource_documentation(self):
        """``resource_documentation`` URL (omitted when empty)."""
        resource = self.get_protected_resource(self.request)
        if resource is not None and resource.resource_documentation:
            return resource.resource_documentation
        return oauth2_settings.OAUTH2_PROTECTED_RESOURCE_DOCUMENTATION

    def get_resource_policy_uri(self):
        """``resource_policy_uri`` URL (omitted when empty)."""
        resource = self.get_protected_resource(self.request)
        if resource is not None and resource.resource_policy_uri:
            return resource.resource_policy_uri
        return oauth2_settings.OAUTH2_PROTECTED_RESOURCE_POLICY_URI

    def get_resource_tos_uri(self):
        """``resource_tos_uri`` URL (omitted when empty)."""
        resource = self.get_protected_resource(self.request)
        if resource is not None and resource.resource_tos_uri:
            return resource.resource_tos_uri
        return oauth2_settings.OAUTH2_PROTECTED_RESOURCE_TOS_URI

    def get(self, request, *args, **kwargs):
        self.request = request
        data = {"resource": self.get_resource(request)}

        authorization_servers = self.get_authorization_servers(request)
        if authorization_servers:
            data["authorization_servers"] = authorization_servers

        scopes_supported = self.get_scopes_supported()
        if scopes_supported:
            data["scopes_supported"] = scopes_supported
        data["bearer_methods_supported"] = self.get_bearer_methods_supported()

        # Optional human-readable fields are only advertised when configured.
        for key, value in [
            ("resource_name", self.get_resource_name()),
            ("resource_documentation", self.get_resource_documentation()),
            ("resource_policy_uri", self.get_resource_policy_uri()),
            ("resource_tos_uri", self.get_resource_tos_uri()),
        ]:
            if value:
                data[key] = value

        response = JsonResponse(data)
        response["Access-Control-Allow-Origin"] = "*"
        return response
