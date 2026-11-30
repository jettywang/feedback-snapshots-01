Application Views
=================

A set of views is provided to let users handle application instances without accessing Django Admin
Site. Application views are listed at the url ``applications/`` and you can register a new one at the
url ``applications/register``. You can override default templates located in
:file:`templates/oauth2_provider` folder and provide a custom layout. Every view provides access only to
data belonging to the logged in user who performs the request.

Applications registered through these views have no explicit introspection eligibility, so the
deployment's ``INTROSPECTION_UNCONFIRMED_POLICY`` decides whether they may call the token
introspection endpoint (see :ref:`introspection-authorization`). The views do not expose the grant;
an administrator confirms it in the Django admin. Under the default legacy policy a client
registered here introspects like any other application, so anyone who can log in can register one
that does; to refuse the grant as applications are registered here, see
:ref:`introspection-open-registration`.


.. automodule:: oauth2_provider.views.application
    :members:
