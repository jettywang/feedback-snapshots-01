"""Definition promotion drill: two directories sharing display names.

Run from the repository root:

    python tut_definition_promotion.py

The script uses two Server.from_definition() samples. Both directories expose
the same display name ('corp-schema') and the same schema element names
('corpAccessTier'/'corpAccessProfile'), but they are different directories with
different meanings. A candidate is selected by directory identity and version,
never by display name.
"""

from ldap3.definition import run_promotion_drill, format_drill_report, restore_evidence, DefinitionRegistry
from ldap3.definition.samples import headquarters_current_server


def main():
    report = run_promotion_drill()
    print(format_drill_report(report))
    print()

    normal = report['normal_switch']
    print('normal switch evidence:')
    for record in normal['recovery']['records']:
        print('  ' + record['dn'] + ' ' + record['attribute'] + ' raw=' + str(record['raw_values']) +
              ' interpreted=' + str(record['values']) + ' by ' + record['interpreted_by'])

    refused = report['without_approval']
    print()
    print('refused candidate kept current version: ' + refused['promotion']['current']['label'])
    print('refused reasons:')
    for reason in refused['promotion']['reasons']:
        print('  - ' + reason)

    # A failure drill: an approved candidate whose schema can no longer interpret existing
    # evidence is refused, and the old configuration keeps explaining the evidence.
    registry = DefinitionRegistry()
    current = registry.register_active(headquarters_current_server(), label='hq-schema-20260101')
    registry.record_evidence(current.directory, 'cn=alice,ou=people,o=test', 'corpAccessTier', [b'gold'])
    recovery = restore_evidence(registry, current.directory)
    print()
    print('failure drill recovery with old configuration: ' + recovery.used_version.label +
          ' records=' + str(len(recovery.records)))


if __name__ == '__main__':
    main()
