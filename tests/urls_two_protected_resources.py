"""Two real, separately mounted RFC 9728 protected resources.

Each mount publishes its own metadata document (path-component form) and protects a
view bound to that mount's approved resource identifier, so request-level tests can
follow the ``WWW-Authenticate`` challenge from one mount to its document to its
authorization server without touching the other mount.
"""

from django.http import JsonResponse
from django.urls import include, path

from oauth2_provider.resource_server.views.generic import ProtectedResourceMetadataView
from oauth2_provider.urls import metadata_urlpatterns


class ResourceOneView(ProtectedResourceMetadataView):
    resource_identifier = "http://testserver/api/v1"

    def get(self, request, *args, **kwargs):
        return JsonResponse({"mount": "v1", "resource_owner": request.resource_owner.username})


class ResourceTwoView(ProtectedResourceMetadataView):
    resource_identifier = "http://testserver/api/v2"

    def get(self, request, *args, **kwargs):
        return JsonResponse({"mount": "v2", "resource_owner": request.resource_owner.username})


urlpatterns = [
    # The RFC 9728 documents live at the domain root, one per approved resource.
    path("", include((metadata_urlpatterns, "oauth2_provider"), namespace="oauth2_metadata")),
    # The provider itself (authorize/token) under a prefix.
    path("o/", include("oauth2_provider.urls", namespace="oauth2_provider")),
    # Two independently mounted resource views.
    path("api/v1/things/", ResourceOneView.as_view(), name="resource-v1"),
    path("api/v2/things/", ResourceTwoView.as_view(), name="resource-v2"),
]
