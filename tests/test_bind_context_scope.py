"""Acceptance regression: request-scoped temporary database binding.

Two in-memory SQLite databases carry the same schema and the same model
names (``Customer`` / ``Order`` / ``OrderItem``).  Two requests interleave
eager loading (``prefetch`` over forward and reverse relations) with nested
``bind_ctx`` blocks, one of which exits through an exception.  Returned rows
are checked against the real DB-API connection Peewee executes on, and the
models are queried again after every context has unwound.

The same scenario is exercised with the default ``Metadata`` (the context
scope isolates concurrent requests) and with
``ThreadSafeDatabaseMetadata`` (the documented thread-local metadata).
"""
import threading
import traceback
import uuid

import pytest

from peewee import CharField
from peewee import ForeignKeyField
from peewee import Metadata
from peewee import Model
from peewee import SqliteDatabase
from peewee import prefetch
from playhouse.shortcuts import ThreadSafeDatabaseMetadata


def _memory_db(label):
    # Shared-cache in-memory database: every connection in this process
    # (including the per-thread connections Peewee opens) sees the same
    # tables and rows, while the database itself never touches disk.
    uri = 'file:fb58516_%s_%s?mode=memory&cache=shared' % (
        label, uuid.uuid4().hex)
    return SqliteDatabase(uri, uri=True)


def _make_models(metadata_class, default_db):
    class Base(Model):
        class Meta:
            database = default_db
            model_metadata_class = metadata_class

    class Customer(Base):
        name = CharField()

    class Order(Base):
        customer = ForeignKeyField(Customer, backref='orders')
        label = CharField()

    class OrderItem(Base):
        order = ForeignKeyField(Order, backref='items')
        sku = CharField()

    return Customer, Order, OrderItem


def _seed(db, tag, models):
    Customer, Order, OrderItem = models
    with db.bind_ctx(list(models)):
        db.create_tables(list(models), safe=True)
        first_customer = Customer.create(name='%s-customer-1' % tag)
        first_order = Order.create(customer=first_customer,
                                   label='%s-order-1' % tag)
        OrderItem.create(order=first_order, sku='%s-item-1' % tag)
        second_customer = Customer.create(name='%s-customer-2' % tag)
        second_order = Order.create(customer=second_customer,
                                     label='%s-order-2' % tag)
        OrderItem.create(order=second_order, sku='%s-item-2' % tag)


def _raw_snapshot(db):
    # ``db.connection()`` is the live DB-API connection for the current
    # thread's Peewee connection state -- the same connection ORM queries use.
    conn = db.connection()
    customers = [row[0] for row in conn.execute(
        'SELECT name FROM customer ORDER BY id')]
    orders = [row[0] for row in conn.execute(
        'SELECT label FROM "order" ORDER BY id')]
    items = [row[0] for row in conn.execute(
        'SELECT sku FROM orderitem ORDER BY id')]
    return conn, customers, orders, items


def _prefetch_report(models):
    Customer, Order, OrderItem = models
    customers = prefetch(Customer.select(), Order.select(), OrderItem.select())
    return {
        'customers': [customer.name for customer in customers],
        'orders': sorted(order.label
                         for customer in customers
                         for order in customer.orders),
        'items': sorted(item.sku
                        for customer in customers
                        for order in customer.orders
                        for item in order.items),
    }


EXPECTED = {
    'A': {
        'customers': ['A-customer-1', 'A-customer-2'],
        'orders': ['A-order-1', 'A-order-2'],
        'items': ['A-item-1', 'A-item-2'],
    },
    'B': {
        'customers': ['B-customer-1', 'B-customer-2'],
        'orders': ['B-order-1', 'B-order-2'],
        'items': ['B-item-1', 'B-item-2'],
    },
}


def test_interleaved_prefetch_nested_binding_and_exception():
    db_a = _memory_db('a')
    db_b = _memory_db('b')
    models = _make_models(Metadata, db_a)
    Customer, Order, OrderItem = models
    _seed(db_a, 'A', models)
    _seed(db_b, 'B', models)

    # Request A enters its report binding and holds a fully prefetched report.
    context_a = Customer.bind_ctx(db_a)
    context_a.__enter__()
    try:
        report_a = _prefetch_report(models)
        assert report_a == EXPECTED['A']
        conn_a, raw_a_customers, raw_a_orders, raw_a_items = _raw_snapshot(db_a)
        assert (raw_a_customers, raw_a_orders, raw_a_items) == (
            EXPECTED['A']['customers'], EXPECTED['A']['orders'],
            EXPECTED['A']['items'])
        assert db_a._state.conn is conn_a

        # Request B interleaves inside A's open context: prefetch, a nested
        # related-model binding, then an abnormal exit.
        with pytest.raises(RuntimeError, match='B report failed'):
            with Customer.bind_ctx(db_b):
                report_b = _prefetch_report(models)
                assert report_b == EXPECTED['B']
                conn_b, raw_b_customers, raw_b_orders, raw_b_items = \
                    _raw_snapshot(db_b)
                assert (raw_b_customers, raw_b_orders, raw_b_items) == (
                    EXPECTED['B']['customers'], EXPECTED['B']['orders'],
                    EXPECTED['B']['items'])
                assert db_b._state.conn is conn_b

                with Order.bind_ctx(db_b):
                    assert [order.label for order in Order.select()] == \
                        EXPECTED['B']['orders']

                with OrderItem.bind_ctx(db_b):
                    assert [item.sku for item in OrderItem.select()] == \
                        EXPECTED['B']['items']

                raise RuntimeError('B report failed')

        # B's exception unwound its own context; A's caller binding is intact.
        assert Customer._meta.database is db_a
        assert Order._meta.database is db_a
        assert OrderItem._meta.database is db_a

        # A keeps serving its own relations: a fresh prefetch and lazy
        # forward/reverse relationship access both land in library A.
        assert _prefetch_report(models) == EXPECTED['A']
        customer = Customer.get(Customer.name == 'A-customer-1')
        assert [order.label for order in customer.orders] == ['A-order-1']
        order = Order.get(Order.label == 'A-order-1')
        assert order.customer.name == 'A-customer-1'
        assert [item.sku for item in order.items] == ['A-item-1']
    finally:
        context_a.__exit__(None, None, None)

    # After every context exited, the next query uses the caller default.
    assert Customer._meta.database is db_a
    assert [customer.name for customer in Customer.select()] == \
        EXPECTED['A']['customers']
    _, customers_a, orders_a, items_a = _raw_snapshot(db_a)
    assert (customers_a, orders_a, items_a) == (
        EXPECTED['A']['customers'], EXPECTED['A']['orders'],
        EXPECTED['A']['items'])
    _, customers_b, orders_b, items_b = _raw_snapshot(db_b)
    assert (customers_b, orders_b, items_b) == (
        EXPECTED['B']['customers'], EXPECTED['B']['orders'],
        EXPECTED['B']['items'])

    db_a.close()
    db_b.close()


@pytest.mark.parametrize('metadata_class', [Metadata, ThreadSafeDatabaseMetadata])
def test_parallel_requests_keep_their_own_relations(metadata_class):
    db_a = _memory_db('thread-a')
    db_b = _memory_db('thread-b')
    models = _make_models(metadata_class, db_a)
    Customer, Order, OrderItem = models
    _seed(db_a, 'A', models)
    _seed(db_b, 'B', models)

    loaded = threading.Barrier(2, timeout=15)
    finished = threading.Barrier(2, timeout=15)
    outcomes = {}
    errors = []

    def request_a():
        try:
            with db_a.bind_ctx(list(models)):
                report = _prefetch_report(models)
                conn, customers, orders, items = _raw_snapshot(db_a)
                outcomes['A'] = {
                    'report': report,
                    'raw': (customers, orders, items),
                    'connection_id': id(conn),
                    'state_conn_is_raw': db_a._state.conn is conn,
                    'meta_db': Customer._meta.database,
                }
                loaded.wait()
                finished.wait()
                outcomes['A_again'] = _prefetch_report(models)
                outcomes['A_lazy_orders'] = [
                    order.label
                    for customer in Customer.select()
                    for order in customer.orders
                ]
        except BaseException:  # pragma: no cover - reported on the main thread
            errors.append(('A', traceback.format_exc()))

    def request_b():
        try:
            loaded.wait()
            try:
                with db_b.bind_ctx(list(models)):
                    report = _prefetch_report(models)
                    conn, customers, orders, items = _raw_snapshot(db_b)
                    outcomes['B'] = {
                        'report': report,
                        'raw': (customers, orders, items),
                        'connection_id': id(conn),
                        'state_conn_is_raw': db_b._state.conn is conn,
                        'meta_db': Customer._meta.database,
                    }
                    with Order.bind_ctx(db_b):
                        outcomes['B_nested_orders'] = [
                            order.label for order in Order.select()]
                    raise RuntimeError('B parallel failure')
            except RuntimeError as exc:
                outcomes['B_raised'] = str(exc)
            # After the abnormal exit the thread's parent binding is restored.
            outcomes['B_after_exit_meta'] = Customer._meta.database
            outcomes['B_post_unwind'] = [
                customer.name for customer in Customer.select()]
            finished.wait()
        except BaseException:  # pragma: no cover - reported on the main thread
            errors.append(('B', traceback.format_exc()))

    thread_a = threading.Thread(target=request_a, name='customer-A')
    thread_b = threading.Thread(target=request_b, name='customer-B')
    thread_a.start()
    thread_b.start()
    thread_a.join(30)
    thread_b.join(30)

    assert not thread_a.is_alive() and not thread_b.is_alive()
    assert errors == [], errors

    assert outcomes['A']['report'] == EXPECTED['A']
    assert outcomes['A']['raw'] == (
        EXPECTED['A']['customers'], EXPECTED['A']['orders'],
        EXPECTED['A']['items'])
    assert outcomes['A']['state_conn_is_raw'] is True
    assert outcomes['A']['meta_db'] is db_a
    assert outcomes['A']['connection_id'] != outcomes['B']['connection_id']
    assert outcomes['A_again'] == EXPECTED['A']
    assert sorted(outcomes['A_lazy_orders']) == EXPECTED['A']['orders']

    assert outcomes['B']['report'] == EXPECTED['B']
    assert outcomes['B']['raw'] == (
        EXPECTED['B']['customers'], EXPECTED['B']['orders'],
        EXPECTED['B']['items'])
    assert outcomes['B']['state_conn_is_raw'] is True
    assert outcomes['B']['meta_db'] is db_b
    assert outcomes['B_nested_orders'] == EXPECTED['B']['orders']
    assert outcomes['B_raised'] == 'B parallel failure'
    assert outcomes['B_after_exit_meta'] is db_a
    assert outcomes['B_post_unwind'] == EXPECTED['A']['customers']

    # Main thread, after both requests exited: the original customer library
    # is the effective default and still reads correctly.
    assert Customer._meta.database is db_a
    assert [customer.name for customer in Customer.select()] == \
        EXPECTED['A']['customers']
    _, customers_a, _, _ = _raw_snapshot(db_a)
    assert customers_a == EXPECTED['A']['customers']

    db_a.close()
    db_b.close()


def test_overlapping_contexts_isolate_plain_metadata():
    # Two requests hold their bind contexts open at the same time.  Request B
    # rebinds the shared model classes to library B while request A is still
    # serving library A.  With process-global metadata alone A would observe
    # B's switch; the context-local scope keeps A on its own connection.
    db_a = _memory_db('overlap-a')
    db_b = _memory_db('overlap-b')
    models = _make_models(Metadata, db_a)
    Customer, Order, OrderItem = models
    _seed(db_a, 'A', models)
    _seed(db_b, 'B', models)

    a_inside = threading.Event()
    b_switched = threading.Event()
    a_verified = threading.Event()
    b_done = threading.Event()
    a_result = {}
    b_result = {}
    errors = []

    def request_a():
        try:
            with Customer.bind_ctx(db_a):
                a_inside.set()
                assert b_switched.wait(15)
                a_result['meta_db'] = Customer._meta.database
                customers = list(Customer.select())
                a_result['customers'] = [customer.name for customer in customers]
                a_result['orders'] = sorted(
                    order.label
                    for customer in customers
                    for order in customer.orders)
                a_verified.set()
                assert b_done.wait(15)
        except BaseException:  # pragma: no cover - surfaced below
            errors.append(('A', __import__('traceback').format_exc()))

    def request_b():
        try:
            assert a_inside.wait(15)
            with Customer.bind_ctx(db_b):
                b_result['meta_db'] = Customer._meta.database
                b_switched.set()
                assert a_verified.wait(15)
                b_result['customers'] = [
                    customer.name for customer in Customer.select()]
            b_done.set()
        except BaseException:  # pragma: no cover - surfaced below
            errors.append(('B', __import__('traceback').format_exc()))

    thread_a = threading.Thread(target=request_a, name='overlap-A')
    thread_b = threading.Thread(target=request_b, name='overlap-B')
    thread_a.start()
    thread_b.start()
    thread_a.join(30)
    thread_b.join(30)

    assert not thread_a.is_alive() and not thread_b.is_alive()
    assert errors == [], errors
    assert a_result['meta_db'] is db_a
    assert a_result['customers'] == EXPECTED['A']['customers']
    assert a_result['orders'] == EXPECTED['A']['orders']
    assert b_result['meta_db'] is db_b
    assert b_result['customers'] == EXPECTED['B']['customers']

    db_a.close()
    db_b.close()


def test_explicit_single_model_bind_still_works():
    default_db = _memory_db('default')
    alt_db = _memory_db('alt')

    class Account(Model):
        name = CharField()

        class Meta:
            database = default_db

    default_db.create_tables([Account])
    Account.create(name='default-one')

    # Explicit temporary single-model binding (with no relations) keeps the
    # established context semantics.
    with Account.bind_ctx(alt_db):
        alt_db.create_tables([Account])
        Account.create(name='alt-one')
        assert [account.name for account in Account.select()] == ['alt-one']
    assert Account._meta.database is default_db
    assert [account.name for account in Account.select()] == ['default-one']

    # Explicit permanent bind() call remains available and is not affected by
    # the request-scope machinery when no scope is active.
    Account.bind(alt_db)
    assert Account._meta.database is alt_db
    assert [account.name for account in Account.select()] == ['alt-one']
    Account.bind(default_db)
    assert Account._meta.database is default_db
    assert [account.name for account in Account.select()] == ['default-one']

    default_db.close()
    alt_db.close()
