"""
"""

# Created on 2026.12.01
#
# This file is part of ldap3.
#
# ldap3 is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# ldap3 is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with ldap3 in the COPYING and COPYING.LESSER files.
# If not, see <http://www.gnu.org/licenses/>.

import unittest

from ldap3 import Server, Connection, MOCK_SYNC, SchemaInfo, DsaInfo
from ldap3.core.exceptions import LDAPDefinitionError, LDAPDefinitionIdentityError, \
    LDAPDefinitionActiveError, LDAPDefinitionEvidenceError
from ldap3.definition import ApprovalRecord, DefinitionRegistry, DefinitionVersion, \
    definition_fingerprint, evidence_fingerprint, evidence_identifiers, restore_evidence, \
    run_promotion_drill, format_drill_report, build_candidate_definition
from ldap3.definition.samples import HQ_DIRECTORY, BRANCH_DIRECTORY, HQ_EVIDENCE, BRANCH_EVIDENCE, \
    headquarters_current_server, headquarters_candidate_server, headquarters_candidate_definition, \
    branch_current_server, branch_candidate_server
from ldap3.protocol.schemas.slapd24 import slapd_2_4_schema, slapd_2_4_dsa_info


INCOMPATIBLE_TIER = "( 1.3.6.1.4.1.55555.1.10 NAME 'corpAccessTier' DESC 'HQ numeric tier' " \
                    "EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )"
HQ_PROFILE_MAY = "( 1.3.6.1.4.1.55555.1.11 NAME 'corpAccessProfile' DESC 'HQ access profile' " \
                 "AUXILIARY MAY corpAccessTier )"


class TestDefinitionIdentity(unittest.TestCase):
    def test_samples_share_display_name_but_not_identity(self):
        hq = headquarters_current_server()
        branch = branch_current_server()
        self.assertEqual(HQ_DIRECTORY['display_name'], BRANCH_DIRECTORY['display_name'])
        self.assertEqual(hq.schema.schema_entry, branch.schema.schema_entry)
        self.assertNotEqual(hq.host, branch.host)
        self.assertNotEqual(DefinitionVersion(hq).directory, DefinitionVersion(branch).directory)

    def test_same_display_name_has_different_fingerprint(self):
        hq = DefinitionVersion(headquarters_current_server(), label='hq')
        branch = DefinitionVersion(branch_current_server(), label='branch')
        self.assertNotEqual(hq.fingerprint, branch.fingerprint)
        # the same raw schema copied to another directory must not reuse the HQ fingerprint
        schema, info = headquarters_candidate_definition()
        imported = Server.from_definition(BRANCH_DIRECTORY['host'], info, schema, port=BRANCH_DIRECTORY['port'])
        copied = DefinitionVersion(imported, label='copied')
        original = DefinitionVersion(Server.from_definition(HQ_DIRECTORY['host'], info, schema,
                                                            port=HQ_DIRECTORY['port']), label='original')
        self.assertNotEqual(copied.fingerprint, original.fingerprint)
        self.assertEqual(copied.schema.attribute_types['corpAccessTier'].oid,
                         original.schema.attribute_types['corpAccessTier'].oid)

    def test_same_display_name_has_different_meaning(self):
        hq = DefinitionVersion(headquarters_current_server(), label='hq')
        branch = DefinitionVersion(branch_current_server(), label='branch')
        self.assertEqual(hq.attribute_identity('corpAccessTier')['syntax'],
                         '1.3.6.1.4.1.1466.115.121.1.15')
        self.assertEqual(branch.attribute_identity('corpAccessTier')['syntax'],
                         '1.3.6.1.4.1.1466.115.121.1.27')

    def test_directory_key_rejects_missing_host(self):
        with self.assertRaises(LDAPDefinitionIdentityError):
            DefinitionVersion(Server.from_definition('', DsaInfo.from_json(slapd_2_4_dsa_info),
                                                      SchemaInfo.from_json(slapd_2_4_schema)))

    def test_verify_server_detects_presented_copy(self):
        version = DefinitionVersion(headquarters_candidate_server(), label='hq-candidate')
        reasons = version.verify_server(headquarters_current_server())
        self.assertEqual(len(reasons), 1)
        self.assertIn('fingerprint does not match', reasons[0])
        other = Server.from_definition(BRANCH_DIRECTORY['host'],
                                       DsaInfo.from_json(slapd_2_4_dsa_info),
                                       SchemaInfo.from_json(slapd_2_4_schema), port=BRANCH_DIRECTORY['port'])
        reasons = version.verify_server(other)
        self.assertIn('bound to ' + version.directory.as_string, reasons[0])


class TestApprovalRecord(unittest.TestCase):
    def setUp(self):
        self.candidate = DefinitionVersion(headquarters_candidate_server(), label='hq-candidate')

    def test_approval_for_directory_verifies(self):
        approval = ApprovalRecord.for_version(self.candidate, 'CHG-1', 'security', '2026-12-01T09:00:00Z')
        self.assertEqual(approval.verify_for(self.candidate), [])
        self.assertEqual(approval.to_dict()['approval_id'], 'CHG-1')

    def test_approval_for_other_directory_is_refused(self):
        branch = DefinitionVersion(branch_candidate_server(), label='branch-candidate')
        approval = ApprovalRecord.for_version(branch, 'CHG-1', 'security', '2026-12-01T09:00:00Z')
        reasons = approval.verify_for(self.candidate)
        self.assertTrue(reasons)
        self.assertIn('different candidate fingerprint', reasons[1])

    def test_approval_survives_a_ledger_roundtrip(self):
        approval = ApprovalRecord.for_version(self.candidate, 'CHG-1', 'security', '2026-12-01T09:00:00Z',
                                             note='ledger entry')
        reloaded = ApprovalRecord.from_dict(approval.to_dict())
        self.assertEqual(reloaded.verify_for(self.candidate), [])
        self.assertEqual(reloaded.to_dict()['seal'], approval.to_dict()['seal'])

    def test_tampered_approval_seal_is_detected(self):
        approval = ApprovalRecord.for_version(self.candidate, 'CHG-1', 'security', '2026-12-01T09:00:00Z')
        payload = approval.to_dict()
        payload['approved_by'] = 'someone-else'
        tampered = ApprovalRecord(payload['directory'] if False else self.candidate.directory,
                                  payload['definition_fingerprint'], payload['definition_label'],
                                  payload['approval_id'], payload['approved_by'], payload['approved_at'],
                                  note=payload['note'], seal=payload['seal'])
        reasons = tampered.verify_for(self.candidate)
        self.assertTrue(any('seal is invalid' in reason for reason in reasons))

    def test_missing_approval_refuses_candidate(self):
        registry = DefinitionRegistry()
        current = registry.register_active(headquarters_current_server(), label='hq-current')
        registry.stage_candidate(self.candidate, approval=None)
        report = registry.precheck(self.candidate)
        self.assertFalse(report.can_apply)
        self.assertIn('no approval record', ' '.join(report.reasons))


class TestPrecheckAndSwitch(unittest.TestCase):
    def test_normal_switch(self):
        registry = DefinitionRegistry()
        current = registry.register_active(headquarters_current_server(), label='hq-schema-20260101')
        evidence = registry.record_evidence(current.directory, HQ_EVIDENCE['dn'], HQ_EVIDENCE['attribute'],
                                            HQ_EVIDENCE['values'])
        candidate = DefinitionVersion(headquarters_candidate_server(), label='hq-schema-20261201')
        approval = ApprovalRecord.for_version(candidate, 'CHG-20261201-0001', 'directory-security',
                                              '2026-12-01T09:30:00Z', note='HQ permission mapping')
        registry.stage_candidate(candidate, approval=approval)

        report = registry.precheck(candidate, presented_server=headquarters_candidate_server())
        self.assertTrue(report.can_apply)
        self.assertTrue(report.approved)
        self.assertEqual(report.current.label, 'hq-schema-20260101')

        result = registry.apply(candidate, presented_server=headquarters_candidate_server())
        self.assertTrue(result.applied)
        self.assertEqual(result.status, 'applied')
        self.assertEqual(result.previous.label, 'hq-schema-20260101')
        self.assertEqual(result.current.label, 'hq-schema-20261201')
        self.assertEqual(result.report.approval.approval_id, 'CHG-20261201-0001')

        recovery = restore_evidence(registry, candidate.directory)
        self.assertTrue(recovery.success)
        self.assertEqual(recovery.records[0]['values'], ['gold'])
        self.assertEqual(recovery.records[0]['interpreted_by'], 'hq-schema-20261201')
        self.assertEqual(recovery.records[0]['raw_values'], [evidence.to_dict()['raw_values'][0]])

        view = registry.view(candidate.directory)
        self.assertEqual(view.current.label, 'hq-schema-20261201')
        self.assertEqual(view.last_applied.label, 'hq-schema-20260101')
        self.assertEqual(view.candidates, [])

        explainers = registry.explanation_versions(candidate.directory)
        self.assertEqual(explainers[0].label, 'hq-schema-20261201')
        self.assertIn('hq-schema-20260101', [version.label for version in explainers])

    def test_candidate_without_approval_is_refused_and_old_config_keeps_evidence(self):
        registry = DefinitionRegistry()
        current = registry.register_active(branch_current_server(), label='branch-schema-20260101')
        registry.record_evidence(current.directory, BRANCH_EVIDENCE['dn'], BRANCH_EVIDENCE['attribute'],
                                 BRANCH_EVIDENCE['values'])
        candidate = DefinitionVersion(branch_candidate_server(), label='branch-schema-20261201')
        hq_candidate = DefinitionVersion(headquarters_candidate_server(), label='hq-schema-20261201')
        wrong_approval = ApprovalRecord.for_version(hq_candidate, 'CHG-20261201-0001', 'directory-security',
                                                    '2026-12-01T09:30:00Z')
        registry.stage_candidate(candidate, approval=wrong_approval)

        report = registry.precheck(candidate, presented_server=branch_candidate_server())
        self.assertFalse(report.can_apply)
        self.assertFalse(report.approved)
        self.assertTrue(any('was issued for' in reason for reason in report.reasons))

        result = registry.apply(candidate, presented_server=branch_candidate_server())
        self.assertFalse(result.applied)
        self.assertEqual(result.status, 'refused')
        self.assertEqual(result.current.label, 'branch-schema-20260101')

        recovery = restore_evidence(registry, current.directory)
        self.assertTrue(recovery.success)
        self.assertFalse(recovery.fallback)
        self.assertEqual(recovery.records[0]['values'], [7])
        self.assertEqual(recovery.records[0]['interpreted_by'], 'branch-schema-20260101')

    def test_approved_candidate_with_unreadable_evidence_is_refused(self):
        registry = DefinitionRegistry()
        current = registry.register_active(headquarters_current_server(), label='hq-schema-20260101')
        evidence = registry.record_evidence(current.directory, HQ_EVIDENCE['dn'], HQ_EVIDENCE['attribute'],
                                            HQ_EVIDENCE['values'])
        schema, info = build_candidate_definition(slapd_2_4_schema, schema_entry='cn=corp-schema',
                                                  create_timestamp='20260101090000Z',
                                                  modify_timestamp='20261201120000Z',
                                                  attribute_definitions=[INCOMPATIBLE_TIER],
                                                  object_class_definitions=[HQ_PROFILE_MAY],
                                                  bundled_info=slapd_2_4_dsa_info)
        incompatible = Server.from_definition(HQ_DIRECTORY['host'], info, schema, port=HQ_DIRECTORY['port'])
        candidate = DefinitionVersion(incompatible, label='hq-schema-20261201-bad')
        approval = ApprovalRecord.for_version(candidate, 'CHG-2', 'directory-security', '2026-12-01T10:00:00Z')
        registry.stage_candidate(candidate, approval=approval)

        report = registry.precheck(candidate)
        self.assertFalse(report.can_apply)
        self.assertTrue(any('not valid in version' in reason for reason in report.reasons))

        result = registry.apply(candidate)
        self.assertFalse(result.applied)
        self.assertEqual(result.current.label, 'hq-schema-20260101')

        recovery = restore_evidence(registry, current.directory)
        self.assertTrue(recovery.success)
        self.assertEqual(recovery.used_version.label, 'hq-schema-20260101')
        self.assertEqual(recovery.records[0]['values'], ['gold'])
        # the failed candidate left the evidence and its recording version intact
        self.assertEqual(evidence.to_dict()['recorded_version'], 'hq-schema-20260101')
        self.assertEqual(evidence_identifiers(evidence)['fingerprint'], evidence.fingerprint)

    def test_recovery_falls_back_to_last_applied(self):
        registry = DefinitionRegistry()
        first = registry.register_active(headquarters_current_server(), label='hq-v1')
        registry.record_evidence(first.directory, HQ_EVIDENCE['dn'], HQ_EVIDENCE['attribute'],
                                 HQ_EVIDENCE['values'])
        candidate = DefinitionVersion(headquarters_candidate_server(), label='hq-v2')
        registry.stage_candidate(candidate, approval=ApprovalRecord.for_version(candidate, 'CHG-3', 'security',
                                                                                 '2026-12-01T11:00:00Z'))
        result = registry.apply(candidate)
        self.assertTrue(result.applied)
        self.assertEqual(result.previous.label, 'hq-v1')
        recovery = registry.recover(candidate.directory)
        self.assertEqual(recovery.used_version.label, 'hq-v2')
        self.assertFalse(recovery.fallback)


class TestRegistryView(unittest.TestCase):
    def test_view_lists_current_candidate_and_last_applied(self):
        registry = DefinitionRegistry()
        current = registry.register_active(headquarters_current_server(), label='hq-v1')
        candidate = DefinitionVersion(headquarters_candidate_server(), label='hq-v2')
        registry.stage_candidate(candidate, approval=ApprovalRecord.for_version(
            candidate, 'CHG-4', 'security', '2026-12-01T12:00:00Z'))
        view = registry.view(current.directory)
        self.assertEqual(view.current.label, 'hq-v1')
        self.assertEqual(view.last_applied, None)
        self.assertEqual(len(view.candidates), 1)
        self.assertEqual(view.candidates[0]['label'], 'hq-v2')
        self.assertTrue(view.candidates[0]['approved'])
        view_dict = view.to_dict()
        self.assertEqual(view_dict['directory']['host'], HQ_DIRECTORY['host'])
        self.assertEqual(view_dict['candidates'][0]['approval_id'], 'CHG-4')

    def test_register_active_twice_is_refused(self):
        registry = DefinitionRegistry()
        current = registry.register_active(headquarters_current_server(), label='hq-v1')
        self.assertEqual(registry.register_active(headquarters_current_server(), label='hq-v1'), current)
        with self.assertRaises(LDAPDefinitionActiveError):
            registry.register_active(headquarters_candidate_server(), label='hq-v2')

    def test_staged_unknown_version_cannot_be_applied(self):
        registry = DefinitionRegistry()
        registry.register_active(headquarters_current_server(), label='hq-v1')
        unregistered = DefinitionVersion(headquarters_candidate_server(), label='unregistered')
        with self.assertRaises(LDAPDefinitionError):
            registry.apply(unregistered)


class TestEvidenceHandling(unittest.TestCase):
    def test_evidence_fingerprint_changes_with_raw_values(self):
        registry = DefinitionRegistry()
        current = registry.register_active(headquarters_current_server(), label='hq-v1')
        first = registry.record_evidence(current.directory, 'cn=a,o=test', 'corpAccessTier', [b'gold'])
        second = registry.record_evidence(current.directory, 'cn=a,o=test', 'corpAccessTier', [b'platinum'])
        self.assertNotEqual(evidence_fingerprint(first), evidence_fingerprint(second))

    def test_evidence_must_be_bytes_and_known(self):
        registry = DefinitionRegistry()
        current = registry.register_active(headquarters_current_server(), label='hq-v1')
        with self.assertRaises(LDAPDefinitionEvidenceError):
            registry.record_evidence(current.directory, 'cn=a,o=test', 'unknownAttribute', [b'x'])
        with self.assertRaises(LDAPDefinitionEvidenceError):
            registry.record_evidence(current.directory, 'cn=a,o=test', 'uidNumber', [b'not-a-number'])

    def test_evidence_cannot_be_recorded_against_incompatible_attribute_syntax(self):
        registry = DefinitionRegistry()
        current = registry.register_active(headquarters_current_server(), label='hq-v1')
        with self.assertRaises(LDAPDefinitionEvidenceError):
            registry.record_evidence(current.directory, 'cn=a,o=test', 'uidNumber', [b'not-a-number'])


class TestDrill(unittest.TestCase):
    def test_drill_reports_normal_switch_and_refusal(self):
        report = run_promotion_drill()
        self.assertEqual(report['normal_switch']['promotion']['status'], 'applied')
        self.assertTrue(report['normal_switch']['recovery']['success'])
        self.assertEqual(report['without_approval']['promotion']['status'], 'refused')
        self.assertFalse(report['without_approval']['promotion']['applied'])
        self.assertTrue(report['without_approval']['recovery']['success'])
        self.assertEqual(report['without_approval']['promotion']['current']['label'], 'branch-schema-20260101')
        text = format_drill_report(report)
        self.assertIn('normal switch: applied', text)
        self.assertIn('candidate without approval: refused', text)
        self.assertIn('CHG-20261201-0001', text)


class TestFromDefinitionSamples(unittest.TestCase):
    def test_candidate_is_a_real_from_definition_server(self):
        candidate = headquarters_candidate_server()
        self.assertIsInstance(candidate, Server)
        self.assertIsInstance(candidate.schema, SchemaInfo)
        self.assertIsInstance(candidate.info, DsaInfo)
        self.assertIn('corpAccessScope', candidate.schema.attribute_types)
        self.assertIn('corpAccessProfile', candidate.schema.object_classes)
        connection = Connection(candidate, user='cn=admin,o=test', password='secret', client_strategy=MOCK_SYNC)
        connection.strategy.add_entry('cn=admin,o=test', {'userPassword': 'secret'})
        self.assertTrue(connection.bind())

    def test_candidate_drives_mock_directory_operations(self):
        candidate = headquarters_candidate_server()
        connection = Connection(candidate, user='cn=admin,o=test', password='secret', client_strategy=MOCK_SYNC)
        connection.strategy.add_entry('cn=admin,o=test', {'userPassword': 'secret'})
        self.assertTrue(connection.bind())
        self.assertTrue(connection.add('cn=carol,ou=people,o=test', object_class=['inetOrgPerson'],
                                       attributes={'sn': 'carol', 'cn': 'carol'}))
        self.assertTrue(connection.add('cn=erik,ou=people,o=test',
                                       object_class=['inetOrgPerson', 'corpAccessProfile'],
                                       attributes={'sn': 'erik', 'cn': 'erik', 'corpAccessTier': 'gold',
                                                   'corpAccessScope': 'hq'}))
        connection.unbind()

    def test_branch_candidate_uses_numeric_tier(self):
        branch = branch_candidate_server()
        connection = Connection(branch, user='cn=admin,o=test', password='secret', client_strategy=MOCK_SYNC)
        connection.strategy.add_entry('cn=admin,o=test', {'userPassword': 'secret'})
        self.assertTrue(connection.bind())
        self.assertTrue(connection.add('cn=frank,ou=people,o=test',
                                       object_class=['inetOrgPerson', 'corpAccessProfile'],
                                       attributes={'sn': 'frank', 'cn': 'frank', 'corpAccessTier': 7}))
        connection.unbind()

    def test_current_and_candidate_roundtrip_through_json(self):
        for server in (headquarters_current_server(), headquarters_candidate_server(), branch_current_server()):
            schema_json = server.schema.to_json()
            info_json = server.info.to_json()
            rebuilt = Server.from_definition(server.host, DsaInfo.from_json(info_json),
                                             SchemaInfo.from_json(schema_json, schema=None),
                                             port=server.port)
            self.assertEqual(definition_fingerprint(server.schema, server.info,
                                                    DefinitionVersion(server).directory),
                             definition_fingerprint(rebuilt.schema, rebuilt.info,
                                                    DefinitionVersion(rebuilt).directory))


if __name__ == '__main__':
    unittest.main()
