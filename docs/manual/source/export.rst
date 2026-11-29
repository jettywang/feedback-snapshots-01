Export authorization
####################

The JSON, LDIF and file exports (:meth:`Connection.response_to_json`,
:meth:`Connection.response_to_ldif`, :meth:`Connection.response_to_file`) and
the entry exports (:meth:`Entry.entry_to_json`, :meth:`Entry.entry_to_ldif`)
are guarded by an export authorization that is independent from read access.

Read access lets a caller run a search and receive the full response. Export
access is a separate delegation: a caller that can read the response still
needs an :class:`ExportGrant` covering the export purpose and entry point it
uses.  The original response is always left untouched; each formatter works on
a private copy.

Model
=====

* ``EXPORT_VIEW`` grants sight of the response fields.  A view grant can be
  limited to a set of attributes.
* ``EXPORT_SUMMARIZE`` grants only the membership count of each entry, exposed
  as the synthetic ``memberCount`` attribute.  The members themselves are not
  emitted.
* Each grant names the formats it covers (``EXPORT_JSON``, ``EXPORT_LDIF``,
  ``EXPORT_FILE``); when omitted it covers all three.

When both purposes are granted the export uses ``EXPORT_VIEW`` by default, and a
call can pick a purpose explicitly with the ``purpose`` parameter.

Usage
=====

::

    from ldap3 import Connection, Server, ExportAuthorization, ExportGrant, \
        EXPORT_VIEW, EXPORT_SUMMARIZE, EXPORT_JSON, EXPORT_LDIF

    authorization = ExportAuthorization([
        ExportGrant(purposes=[EXPORT_VIEW], formats=[EXPORT_JSON], attributes=['cn', 'mail']),
        ExportGrant(purposes=[EXPORT_SUMMARIZE], formats=[EXPORT_LDIF]),
    ])
    connection = Connection(server, user, password, export_authorization=authorization)

    connection.search(base, '(cn=team)', attributes=['cn', 'member'])
    connection.response_to_json()                  # view: cn, mail only
    connection.response_to_ldif()                  # summarize: memberCount only
    connection.response_to_json(purpose=EXPORT_SUMMARIZE)  # denied: no summarize grant for JSON

A caller configured with an empty :class:`ExportAuthorization` can still read
the full response but every export entry point raises
:class:`LDAPExportAuthorizationDeniedError`.

When ``export_authorization`` is left as ``None`` the historical behaviour is
preserved and no export authorization is enforced.

Entry exports
=============

Entries obtained through ``connection.entries`` inherit the export
authorization of the connection that produced them, so
``entry.entry_to_json()`` and ``entry.entry_to_ldif()`` apply the same rules.
A grant can be supplied per call with the ``export_authorization`` parameter.

Membership counting
===================

A summarize export counts the values of the configured membership attribute
(``export_membership_attribute`` on the connection, or the grant's
``membership_attribute``). When neither is set, ``member``, ``uniqueMember`` and
``memberUid`` are inspected in order.
