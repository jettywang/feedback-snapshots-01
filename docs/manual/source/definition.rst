Definition promotion
####################

Offline schema definitions are often exported to an isolated environment and
attached to more than one directory. Two directories can publish the same
display names (for example the same ``schema_entry`` and the same attribute
names) while giving them different meanings. A definition must therefore be
selected by the identity of the actual directory and by its version, never by
a display name alone.

The :mod:`ldap3.definition` package builds on :meth:`Server.from_definition`
and keeps, for every directory:

* the **current** definition,
* the staged **candidates** and their approval records,
* the **last applied** version and the application history,
* the evidence recorded under a previous definition.

Directory identity and version
------------------------------

A :class:`DefinitionVersion` is created from a real ``Server`` object (usually
one returned by ``Server.from_definition``)::

    from ldap3.definition import DefinitionVersion

    version = DefinitionVersion(server, label='hq-schema-20261201')
    print(version.directory)      # host:port, not the display name
    print(version.fingerprint)    # covers directory, version and raw definitions

The fingerprint includes the directory address, the schema entry, the
``createTimestamp``/``modifyTimestamp`` values, the raw RFC 4512 definitions
and stable DSA identity attributes (for example ``dsaName`` or
``schemaNamingContext``). Copying a schema to another host keeps the display
names but changes the fingerprint.

Approval records
----------------

A candidate is applied only when an :class:`ApprovalRecord` is sealed for the
same directory and the same candidate fingerprint::

    from ldap3.definition import ApprovalRecord

    approval = ApprovalRecord.for_version(candidate, approval_id='CHG-20261201-0001',
                                          approved_by='directory-security',
                                          approved_at='2026-12-01T09:30:00Z',
                                          note='HQ permission mapping update')

An approval copied from another directory does not verify. The seal also
detects a modified approver, approval time or candidate fingerprint.

Precheck, apply and view
------------------------

::

    from ldap3.definition import DefinitionRegistry

    registry = DefinitionRegistry()
    registry.register_active(current_server, label='hq-schema-20260101')
    registry.stage_candidate(candidate, approval=approval)

    report = registry.precheck(candidate, presented_server=candidate_server)
    result = registry.apply(candidate, presented_server=candidate_server)
    view = registry.view(candidate)

``precheck()`` checks the directory binding, the fingerprint, the approval
record, that the candidate differs from the active version and that all
existing evidence can still be interpreted by the candidate. ``apply()``
repeats the precheck and refuses the candidate if any check fails; the active
definition is left untouched. ``view()`` returns the current definition, the
candidates with their approval state, the last applied version and the
history.

Evidence recovery
-----------------

Evidence is stored with its raw values and with the version that recorded it::

    registry.record_evidence(directory, 'cn=alice,ou=people,o=test', 'corpAccessTier', [b'gold'])
    recovery = restore_evidence(registry, directory)

If the active definition cannot interpret existing evidence (for example the
candidate changed a string-valued attribute into an integer), a failed update
keeps the old configuration. ``restore_evidence()`` uses the active definition,
and falls back to the last applied version when the active one cannot interpret
the evidence. The raw evidence is never rewritten, so the old configuration
keeps explaining the evidence it already holds.

Drill with two sample directories
---------------------------------

``ldap3.definition.samples`` provides two ``Server.from_definition`` samples
that share the display name ``corp-schema`` but bind to different hosts and
give ``corpAccessTier`` different syntaxes::

    from ldap3.definition import run_promotion_drill, format_drill_report

    report = run_promotion_drill()
    print(format_drill_report(report))

The drill produces a normal switch (approved candidate applied, evidence
re-interpreted by the new version) and a refused candidate whose only approval
belongs to the other directory::

    normal switch: applied
      PASS directory-binding: ...
      PASS approval-record: approval CHG-20261201-0001 by directory-security verifies
      ...
    candidate without approval: refused
      FAIL approval-record: approval CHG-20261201-0001 was issued for
        ldap-hq.example.internal:389, not for ldap-branch.example.internal:389
      current:  branch-schema-20260101
      recovery: ok with branch-schema-20260101

The same drill is available as ``tut_definition_promotion.py`` in the
repository root.
