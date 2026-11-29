"""Runnable mock directory transaction for the write-receipt outcome table.

Run from the repository root:

    .venv/bin/python .feedback/write_receipt_example.py

It updates two group entries, forces one read-back to fail, and prints the per-attribute
receipt table plus a plain Writer.commit() comparison.
"""

from ldap3 import Server, Connection, MOCK_SYNC, ObjectDef, Reader, Writer
from ldap3.abstract.receipt import (WRITE_CONFIRMED, WRITE_UNVERIFIED, WRITE_REFUSED,
                                    WRITE_NOT_ATTEMPTED, WRITE_AMBIGUOUS)
from ldap3.core.exceptions import LDAPResponseTimeoutError
from ldap3.protocol.rfc4512 import SchemaInfo, DsaInfo
from ldap3.protocol.schemas.edir914 import edir_9_1_4_schema, edir_9_1_4_dsa_info


BASE = 'ou=permissions,o=test'
TEAM_A = 'cn=team-a,' + BASE
TEAM_B = 'cn=team-b,' + BASE


def build_connection():
    schema = SchemaInfo.from_json(edir_9_1_4_schema)
    info = DsaInfo.from_json(edir_9_1_4_dsa_info, schema)
    server = Server.from_definition('MockSyncServer', info, schema)
    connection = Connection(server, user='cn=admin,o=test', password='secret',
                            client_strategy=MOCK_SYNC, check_names=True)
    for dn, attributes in [
            ('cn=admin,o=test', {'objectClass': 'inetOrgPerson', 'sn': 'admin', 'userPassword': 'secret'}),
            ('ou=permissions,o=test', {'objectClass': 'organizationalUnit', 'ou': 'permissions'}),
            (TEAM_A, {'objectClass': 'groupOfNames', 'cn': 'team-a', 'member': ['cn=ann,ou=people,o=test']}),
            (TEAM_B, {'objectClass': 'groupOfNames', 'cn': 'team-b', 'member': ['cn=bob,ou=people,o=test']}),
            ('cn=ann,ou=people,o=test', {'objectClass': 'inetOrgPerson', 'cn': 'ann', 'sn': 'ann'}),
            ('cn=bob,ou=people,o=test', {'objectClass': 'inetOrgPerson', 'cn': 'bob', 'sn': 'bob'})]:
        connection.strategy.add_entry(dn, attributes)
    connection.bind()
    return connection


def writer_for(connection):
    obj = ObjectDef('groupOfNames', connection)
    reader = Reader(connection, obj, BASE, '(cn=team-*)')
    reader.search()
    return Writer.from_cursor(reader)


def entry(writer, dn):
    for candidate in writer.entries:
        if candidate.entry_dn == dn:
            return candidate
    raise KeyError(dn)


def bind(connection, name, callback):
    """Connection keeps bound copies of the strategy callbacks, so patch both."""
    setattr(connection, name, callback)
    setattr(connection.strategy, name, callback)


def fail_next_read_back(connection):
    """Let the write land, then make the caller's own read-back time out."""
    original_search = connection.strategy.post_send_search

    def post_send_search(payload):
        raise LDAPResponseTimeoutError('simulated local read timeout')
    bind(connection, 'post_send_search', post_send_search)
    return original_search


def restore_read_back(connection, original_search):
    bind(connection, 'post_send_search', original_search)


def print_table(title, rows):
    print('\n' + title)
    print('-' * len(title))
    widths = [max(len(str(row[i])) for row in rows) for i in range(len(rows[0]))]
    for row in rows:
        print('  '.join(str(cell).ljust(width) for cell, width in zip(row, widths)))


def main():
    # 1. explicit refusal: the server rejects one entry, the batch continues
    connection = build_connection()
    writer = writer_for(connection)
    entry(writer, TEAM_A).member += 'cn=ann,ou=people,o=test'
    entry(writer, TEAM_B).member += 'cn=bob,ou=people,o=test'

    original_single = connection.strategy.post_send_single_response

    def refuse_second(payload):
        if payload[1] == 'modifyRequest':
            result = {'result': 50, 'description': 'insufficientAccessRights',
                      'message': 'ACL denies write', 'dn': '', 'referrals': None,
                      'type': 'modifyResponse'}
            connection.result = result
            connection.response = [result]
            return [result]
        return original_single(payload)
    bind(connection, 'post_send_single_response', refuse_second)

    result = writer.commit_with_receipts(refresh=True)
    rows = [('entry', 'attribute', 'write result', 'receipt outcome', 'next action')]
    for receipt in result:
        for attribute in receipt.attributes.values():
            rows.append((receipt.dn, attribute.attribute,
                         'success' if receipt.entry_result and receipt.entry_result.get('result') == 0 else 'insufficientAccessRights',
                         attribute.outcome, attribute.next_action))
    print_table('Explicit refusal, batch continues', rows)

    # 2. write acknowledged, read-back times out: do not resubmit, read again
    connection = build_connection()
    writer = writer_for(connection)
    entry(writer, TEAM_A).member += 'cn=ann,ou=people,o=test'
    original_search = fail_next_read_back(connection)
    result = writer.commit_with_receipts(refresh=True)
    restore_read_back(connection, original_search)
    receipt = result.receipt(TEAM_A)
    print_table('Write acknowledged, read-back unavailable',
                [('entry', 'attribute', 'receipt outcome', 'next action'),
                 (TEAM_A, 'member', receipt.attributes['member'].outcome, receipt.next_action)])
    writer.observe(receipt)
    print('after an explicit read: %s -> %s' % (receipt.attributes['member'].outcome, receipt.next_action))

    # 3. everything confirmed
    connection = build_connection()
    writer = writer_for(connection)
    entry(writer, TEAM_A).member += 'cn=ann,ou=people,o=test'
    entry(writer, TEAM_B).member += 'cn=bob,ou=people,o=test'
    result = writer.commit_with_receipts(refresh=True)
    rows = [('entry', 'attribute', 'receipt outcome', 'next action')]
    for receipt in result:
        for attribute in receipt.attributes.values():
            rows.append((receipt.dn, attribute.attribute, attribute.outcome, attribute.next_action))
    print_table('All confirmed', rows)

    # 4. local timeout: the write lands but the result never arrives; the batch stops
    connection = build_connection()
    writer = writer_for(connection)
    entry(writer, TEAM_A).member += 'cn=ann,ou=people,o=test'
    entry(writer, TEAM_B).member += 'cn=bob,ou=people,o=test'
    original_single = connection.strategy.post_send_single_response

    def timeout_after_write(payload):
        responses = original_single(payload)  # the write is applied in the mock DIT
        if payload[1] == 'modifyRequest':
            raise LDAPResponseTimeoutError('simulated local timeout waiting for the write result')
        return responses
    bind(connection, 'post_send_single_response', timeout_after_write)
    result = writer.commit_with_receipts(refresh=False)
    bind(connection, 'post_send_single_response', original_single)
    submitted = TEAM_A if result.receipt(TEAM_A).attributes['member'].outcome != WRITE_NOT_ATTEMPTED else TEAM_B
    later = TEAM_B if submitted == TEAM_A else TEAM_A
    rows = [('entry', 'role', 'receipt outcome', 'next action')]
    rows.append((submitted, 'submitted, no result', result.receipt(submitted).attributes['member'].outcome,
                 result.receipt(submitted).next_action))
    rows.append((later, 'not reached', result.receipt(later).attributes['member'].outcome,
                 result.receipt(later).next_action))
    print_table('Local timeout stops the batch, later item still queryable', rows)
    writer.observe(result.receipt(submitted))
    print('after an explicit read of the submitted entry: %s -> %s' %
          (result.receipt(submitted).attributes['member'].outcome, result.receipt(submitted).next_action))

    # 5. plain Writer.commit() comparison
    connection = build_connection()
    writer = writer_for(connection)
    entry(writer, TEAM_A).member += 'cn=ann,ou=people,o=test'
    print('\nPlain Writer.commit()')
    print('-' * 21)
    print('returns: %s (aggregate boolean only)' % writer.commit())
    print('entry status: %s' % entry(writer, TEAM_A).entry_status)
    print('receipts available: %s' % hasattr(writer, 'receipts'))


if __name__ == '__main__':
    main()

