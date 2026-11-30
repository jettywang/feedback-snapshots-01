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

from ..core.exceptions import LDAPDefinitionError
from .promotion import ApprovalRecord, DefinitionRegistry, DefinitionVersion, restore_evidence
from .samples import BRANCH_EVIDENCE, HQ_EVIDENCE, branch_candidate_server, branch_current_server, \
    headquarters_candidate_server, headquarters_current_server


def run_promotion_drill(approval_id='CHG-20261201-0001', approver='directory-security'):
    """Run the full approval-recorded definition update drill.

    Returns a dictionary with the registry report and both outcomes:

    * ``normal_switch``: the approved HQ candidate passes precheck, is applied,
      and existing evidence is re-interpreted by the new version.
    * ``without_approval``: the branch candidate is refused because the only
      approval record belongs to the HQ directory (same display names, different directory).
    """
    registry = DefinitionRegistry()

    hq_current = registry.register_active(headquarters_current_server(), label='hq-schema-20260101')
    branch_current = registry.register_active(branch_current_server(), label='branch-schema-20260101')

    if not hq_current.matches_server(headquarters_current_server()):
        raise LDAPDefinitionError('headquarters sample does not round-trip through Server.from_definition')

    hq_evidence = registry.record_evidence(hq_current.directory, HQ_EVIDENCE['dn'], HQ_EVIDENCE['attribute'],
                                           HQ_EVIDENCE['values'])
    branch_evidence = registry.record_evidence(branch_current.directory, BRANCH_EVIDENCE['dn'],
                                               BRANCH_EVIDENCE['attribute'], BRANCH_EVIDENCE['values'])

    hq_candidate = DefinitionVersion(headquarters_candidate_server(), label='hq-schema-20261201')
    approval = ApprovalRecord.for_version(hq_candidate, approval_id=approval_id, approved_by=approver,
                                          approved_at='2026-12-01T09:30:00Z',
                                          note='HQ permission mapping update')

    # a branch candidate exists too, but its approval is the HQ one: same display names do not help
    branch_candidate = DefinitionVersion(branch_candidate_server(), label='branch-schema-20261201')
    registry.stage_candidate(hq_candidate, approval=approval)
    registry.stage_candidate(branch_candidate, approval=approval)

    hq_precheck = registry.precheck(hq_candidate, presented_server=headquarters_candidate_server())
    branch_precheck = registry.precheck(branch_candidate, presented_server=branch_candidate_server())
    hq_switch = registry.apply(hq_candidate, presented_server=headquarters_candidate_server())
    branch_switch = registry.apply(branch_candidate, presented_server=branch_candidate_server())
    hq_recovery = restore_evidence(registry, hq_candidate.directory)
    branch_recovery = restore_evidence(registry, branch_candidate.directory)

    return {
        'samples': {
            'headquarters': hq_current.to_dict(),
            'branch': branch_current.to_dict(),
        },
        'normal_switch': {
            'precheck': hq_precheck.to_dict(),
            'promotion': hq_switch.to_dict(),
            'recovery': hq_recovery.to_dict(),
        },
        'without_approval': {
            'precheck': branch_precheck.to_dict(),
            'promotion': branch_switch.to_dict(),
            'recovery': branch_recovery.to_dict(),
        },
        'views': {
            'headquarters': registry.view(headquarters_candidate_server()).to_dict(),
            'branch': registry.view(branch_candidate_server()).to_dict(),
        },
        'expected_evidence': {
            'headquarters': hq_evidence.to_dict(),
            'branch': branch_evidence.to_dict(),
        },
    }


def format_drill_report(report):
    """Readable rendering of :func:`run_promotion_drill` output.

    The drill result is a plain dictionary; this function is the supported way
    to print it.
    """
    lines = []
    lines.append('definition promotion drill')
    lines.append('  headquarters ' + str(report['samples']['headquarters']['directory']))
    lines.append('  branch       ' + str(report['samples']['branch']['directory']))
    normal = report['normal_switch']
    lines.append('normal switch: ' + normal['promotion']['status'])
    for check in normal['precheck']['checks']:
        lines.append('  ' + ('PASS' if check['ok'] else 'FAIL') + ' ' + check['check'] + ': ' + check['detail'])
    lines.append('  previous: ' + str(normal['promotion']['previous']['label'] if normal['promotion']['previous'] else None))
    lines.append('  current:  ' + str(normal['promotion']['current']['label'] if normal['promotion']['current'] else None))
    lines.append('  recovery: ' + ('ok' if normal['recovery']['success'] else 'failed') +
                 (' (fallback)' if normal['recovery']['fallback'] else '') + ' with ' +
                 str(normal['recovery']['used_version']['label'] if normal['recovery']['used_version'] else None))
    refused = report['without_approval']
    lines.append('candidate without approval: ' + refused['promotion']['status'])
    for check in refused['precheck']['checks']:
        if not check['ok']:
            lines.append('  FAIL ' + check['check'] + ': ' + check['detail'])
    lines.append('  current:  ' + str(refused['promotion']['current']['label'] if refused['promotion']['current'] else None))
    lines.append('  recovery: ' + ('ok' if refused['recovery']['success'] else 'failed') + ' with ' +
                 str(refused['recovery']['used_version']['label'] if refused['recovery']['used_version'] else None))
    return '\n'.join(lines)
