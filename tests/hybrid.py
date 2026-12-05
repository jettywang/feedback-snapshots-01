from pathlib import Path
from unittest import TestCase

from peewee import *
from playhouse.hybrid import *

from .base import ModelTestCase
from .base import TestModel
from .base import requires_models


class Interval(TestModel):
    start = IntegerField()
    end = IntegerField()

    @hybrid_property
    def length(self):
        return self.end - self.start

    @hybrid_method
    def contains(self, point):
        return (self.start <= point) & (point < self.end)

    @hybrid_property
    def radius(self):
        return int(abs(self.length) / 2)

    @radius.expression
    def radius(cls):
        return fn.ABS(cls.length) / 2


class Person(TestModel):
    first = TextField()
    last = TextField()

    @hybrid_property
    def full_name(self):
        return self.first + ' ' + self.last

class SubPerson(Person):
    pass


class TestHybridProperties(ModelTestCase):
    requires = [Interval, Person]

    def setUp(self):
        super(TestHybridProperties, self).setUp()
        intervals = (
            (1, 5),
            (2, 6),
            (3, 5),
            (2, 5))
        for start, end in intervals:
            Interval.create(start=start, end=end)

    def test_hybrid_property(self):
        query = Interval.select().where(Interval.length == 4)
        self.assertSQL(query, (
            'SELECT "t1"."id", "t1"."start", "t1"."end" '
            'FROM "interval" AS "t1" '
            'WHERE (("t1"."end" - "t1"."start") = ?)'), [4])

        results = sorted((i.start, i.end) for i in query)
        self.assertEqual(results, [(1, 5), (2, 6)])

        query = Interval.select().order_by(Interval.id)
        self.assertEqual([i.length for i in query], [4, 4, 2, 3])

    def test_hybrid_method(self):
        query = Interval.select().where(Interval.contains(2))
        self.assertSQL(query, (
            'SELECT "t1"."id", "t1"."start", "t1"."end" '
            'FROM "interval" AS "t1" '
            'WHERE (("t1"."start" <= ?) AND ("t1"."end" > ?))'), [2, 2])

        results = sorted((i.start, i.end) for i in query)
        self.assertEqual(results, [(1, 5), (2, 5), (2, 6)])

        query = Interval.select().order_by(Interval.id)
        self.assertEqual([i.contains(2) for i in query], [1, 1, 0, 1])

    def test_expression(self):
        query = Interval.select().where(Interval.radius == 2)
        self.assertSQL(query, (
            'SELECT "t1"."id", "t1"."start", "t1"."end" '
            'FROM "interval" AS "t1" '
            'WHERE ((ABS("t1"."end" - "t1"."start") / ?) = ?)'), [2, 2])

        self.assertEqual(sorted((i.start, i.end) for i in query),
                         [(1, 5), (2, 6)])

        query = Interval.select().order_by(Interval.id)
        self.assertEqual([i.radius for i in query], [2, 2, 1, 1])

    def test_string_fields(self):
        huey = Person.create(first='huey', last='cat')
        zaizee = Person.create(first='zaizee', last='kitten')

        self.assertEqual(huey.full_name, 'huey cat')
        self.assertEqual(zaizee.full_name, 'zaizee kitten')

        query = Person.select().where(Person.full_name.startswith('huey c'))
        huey_db = query.get()
        self.assertEqual(huey_db.id, huey.id)

    def test_hybrid_model_alias(self):
        Person.create(first='huey', last='cat')
        PA = Person.alias()
        query = PA.select(PA.full_name).where(PA.last == 'cat')
        self.assertSQL(query, (
            'SELECT (("t1"."first" || ?) || "t1"."last") '
            'FROM "person" AS "t1" WHERE ("t1"."last" = ?)'), [' ', 'cat'])
        self.assertEqual(query.tuples()[0], ('huey cat',))

    @requires_models(SubPerson)
    def test_hybrid_subclass_model_alias(self):
        SubPerson.create(first='huey', last='cat')
        SA = SubPerson.alias()
        query = SA.select(SA.full_name).where(SA.last == 'cat')
        self.assertSQL(query, (
            'SELECT (("t1"."first" || ?) || "t1"."last") '
            'FROM "sub_person" AS "t1" WHERE ("t1"."last" = ?)'), [' ', 'cat'])
        self.assertEqual(query.tuples()[0], ('huey cat',))


class Order(TestModel):
    name = TextField()

    @hybrid_property
    def quantity(self):
        return sum([item.qt for item in self.items])

    @quantity.expression
    def quantity(cls):
        return fn.SUM(Item.qt).alias('quantity')

class Item(TestModel):
    order = ForeignKeyField(Order, backref='items')
    qt = IntegerField()


class TestHybridWithRelationship(ModelTestCase):
    requires = [Order, Item]

    def test_hybrid_with_relationship(self):
        data = (
            ('a', (4, 3, 2, 1)),
            ('b', (1000, 300, 30, 7)),
            ('c', ()))
        for name, qts in data:
            o = Order.create(name=name)
            for qt in qts:
                Item.create(order=o, qt=qt)

        query = Order.select().order_by(Order.name)
        self.assertEqual([o.quantity for o in query], [10, 1337, 0])

        query = (Order
                 .select(Order.name, Order.quantity.alias('sql_qt'))
                 .join(Item, JOIN.LEFT_OUTER)
                 .group_by(Order.name)
                 .order_by(Order.name))
        self.assertEqual([o.sql_qt for o in query], [10, 1337, None])


# ---------------------------------------------------------------------------
# Alias-bound hybrid permission contract (FB-20261205-WORK-58525).
#
# The business keeps a "can review work order" policy on one hybrid property.
# The Python instance path and the SQL list-filter path must decide the same
# permission over the same checklist, including the three groups:
#   G1 association present and authorized
#   G2 relationship missing (LEFT OUTER JOIN NULLs)
#   G3 relationship present but not authorized
# The ``@hybrid_property.join(alias, on=...)`` declaration is the official
# entry point that places the aliased association into the list query.
# ---------------------------------------------------------------------------

class ReviewWorkOrder(TestModel):
    code = TextField(unique=True)


class ReviewGrant(TestModel):
    work_order = ForeignKeyField(ReviewWorkOrder, backref='review_grants')
    role = TextField()
    status = TextField(default='active')


REVIEW_GRANT_ALIAS = ReviewGrant.alias('review_grant')
REVIEW_AUTHORIZED_ROLES = ('reviewer', 'lead')


def _review_checklist_match(alias):
    return (alias.role.in_(REVIEW_AUTHORIZED_ROLES) &
            alias.status.in_(('active',)))


@hybrid_property
def review_can_review(self):
    return any(g.role in REVIEW_AUTHORIZED_ROLES and g.status == 'active'
               for g in self.review_grants)


@review_can_review.expression
def review_can_review(cls):
    return Case(None, [(_review_checklist_match(REVIEW_GRANT_ALIAS), True)],
                default=False)


# Declare the aliased association the SQL expression depends on (official
# entry point); ModelSelect applies this LEFT OUTER JOIN automatically.
review_can_review.join(
    REVIEW_GRANT_ALIAS,
    on=(REVIEW_GRANT_ALIAS.work_order == ReviewWorkOrder.id))


ReviewWorkOrder.can_review = review_can_review


@hybrid_method
def review_has_role(self, role):
    return any(g.role == role and g.status == 'active'
               for g in self.review_grants)


@review_has_role.expression
def review_has_role(cls, role):
    return ((REVIEW_GRANT_ALIAS.role == role) &
            (REVIEW_GRANT_ALIAS.status == 'active'))


review_has_role.join(
    REVIEW_GRANT_ALIAS,
    on=(REVIEW_GRANT_ALIAS.work_order == ReviewWorkOrder.id))


ReviewWorkOrder.has_review_role = review_has_role


class TestHybridAliasJoinContract(ModelTestCase):
    requires = [ReviewWorkOrder, ReviewGrant]

    def seed_three_groups(self):
        granted = ReviewWorkOrder.create(code='WO-G1-GRANTED')
        ReviewGrant.create(work_order=granted, role='reviewer',
                           status='active')
        ReviewWorkOrder.create(code='WO-G2-MISSING')
        unauthorized = ReviewWorkOrder.create(code='WO-G3-UNAUTHORIZED')
        ReviewGrant.create(work_order=unauthorized, role='intern',
                           status='active')

    def test_alias_join_sql_shape_and_params(self):
        query = (ReviewWorkOrder.select()
                 .where(ReviewWorkOrder.can_review)
                 .order_by(ReviewWorkOrder.code))
        self.assertSQL(query, (
            'SELECT "t1"."id", "t1"."code" '
            'FROM "review_work_order" AS "t1" '
            'LEFT OUTER JOIN "review_grant" AS "review_grant" '
            'ON ("review_grant"."work_order_id" = "t1"."id") '
            'WHERE CASE WHEN (("review_grant"."role" IN (?, ?)) '
            'AND ("review_grant"."status" IN (?))) THEN ? ELSE ? END '
            'ORDER BY "t1"."code"'),
            ['reviewer', 'lead', 'active', True, False])

    def test_three_groups_python_and_sql_align(self):
        self.seed_three_groups()

        python_verdicts = {
            wo.code: wo.can_review
            for wo in ReviewWorkOrder.select().order_by(ReviewWorkOrder.code)
        }
        self.assertEqual(python_verdicts, {
            'WO-G1-GRANTED': True,
            'WO-G2-MISSING': False,
            'WO-G3-UNAUTHORIZED': False,
        })
        self.assertTrue(all(isinstance(value, bool)
                            for value in python_verdicts.values()))

        query = (ReviewWorkOrder.select()
                 .where(ReviewWorkOrder.can_review)
                 .order_by(ReviewWorkOrder.code))
        sql_codes = [wo.code for wo in query]
        self.assertEqual(sql_codes, ['WO-G1-GRANTED'])

        python_positive = {code for code, value in python_verdicts.items()
                           if value}
        self.assertEqual(set(sql_codes), python_positive)

    def test_sql_scalar_normalizes_missing_relation_to_zero(self):
        self.seed_three_groups()
        query = (ReviewWorkOrder
                 .select(ReviewWorkOrder.code,
                         ReviewWorkOrder.can_review.alias('sql_can'))
                 .order_by(ReviewWorkOrder.code))
        self.assertEqual(list(query.tuples()), [
            ('WO-G1-GRANTED', 1),
            ('WO-G2-MISSING', 0),
            ('WO-G3-UNAUTHORIZED', 0),
        ])

    def test_missing_relation_left_join_preserves_main_row(self):
        self.seed_three_groups()
        all_orders = list(ReviewWorkOrder.select()
                          .order_by(ReviewWorkOrder.code))
        self.assertEqual([wo.code for wo in all_orders], [
            'WO-G1-GRANTED', 'WO-G2-MISSING', 'WO-G3-UNAUTHORIZED'])

        evidence = (ReviewWorkOrder
                    .select(ReviewWorkOrder.code,
                            REVIEW_GRANT_ALIAS.id.alias('grant_id'),
                            REVIEW_GRANT_ALIAS.role.alias('role'),
                            REVIEW_GRANT_ALIAS.status.alias('status'))
                    .with_hybrid_joins(ReviewWorkOrder.can_review)
                    .order_by(ReviewWorkOrder.code,
                              REVIEW_GRANT_ALIAS.id))
        rows_by_code = {}
        for code, grant_id, role, status in evidence.tuples():
            rows_by_code.setdefault(code, []).append(
                (grant_id, role, status))

        # G2 has no association row: the LEFT JOIN surfaces NULLs but keeps
        # the work order.
        self.assertEqual(rows_by_code['WO-G2-MISSING'], [(None, None, None)])
        # G1 has the authorized reviewer row; G3 has a real but unauthorized
        # association row.
        self.assertIn(('reviewer', 'active'),
                      [(row[1], row[2])
                       for row in rows_by_code['WO-G1-GRANTED']])
        self.assertIn(('intern', 'active'),
                      [(row[1], row[2])
                       for row in rows_by_code['WO-G3-UNAUTHORIZED']])

    def test_auto_join_is_idempotent_across_compilations(self):
        query = ReviewWorkOrder.select().where(ReviewWorkOrder.can_review)
        sql_first, _ = query.sql()
        sql_second, _ = query.sql()
        self.assertEqual(sql_first, sql_second)
        self.assertEqual(sql_first.count('LEFT OUTER JOIN'), 1)
        # The single FROM entry is the Join node wrapping the main source;
        # recompilation must not wrap/add a second join.
        self.assertEqual(len(query._from_list), 1)
        join_node = query._from_list[0]
        self.assertEqual(type(join_node).__name__, 'Join')
        self.assertIs(join_node.rhs, REVIEW_GRANT_ALIAS)

    def test_explicit_with_hybrid_joins_entry(self):
        self.seed_three_groups()
        query = (ReviewWorkOrder
                 .select(ReviewWorkOrder.code,
                         REVIEW_GRANT_ALIAS.role.alias('role'))
                 .with_hybrid_joins(ReviewWorkOrder.can_review)
                 .order_by(ReviewWorkOrder.code))
        sql, _ = query.sql()
        self.assertIn('LEFT OUTER JOIN "review_grant" AS "review_grant"', sql)
        roles = {code: role for code, role in query.tuples()}
        self.assertEqual(roles['WO-G1-GRANTED'], 'reviewer')
        self.assertIsNone(roles['WO-G2-MISSING'])
        self.assertEqual(roles['WO-G3-UNAUTHORIZED'], 'intern')

    def test_hybrid_method_alias_join_aligns(self):
        self.seed_three_groups()
        query = (ReviewWorkOrder.select()
                 .where(ReviewWorkOrder.has_review_role('reviewer'))
                 .order_by(ReviewWorkOrder.code))
        self.assertSQL(query, (
            'SELECT "t1"."id", "t1"."code" '
            'FROM "review_work_order" AS "t1" '
            'LEFT OUTER JOIN "review_grant" AS "review_grant" '
            'ON ("review_grant"."work_order_id" = "t1"."id") '
            'WHERE (("review_grant"."role" = ?) '
            'AND ("review_grant"."status" = ?)) '
            'ORDER BY "t1"."code"'),
            ['reviewer', 'active'])
        self.assertEqual([wo.code for wo in query], ['WO-G1-GRANTED'])

    def test_manual_join_same_alias_is_deduplicated(self):
        self.seed_three_groups()
        query = (ReviewWorkOrder.select()
                 .join(REVIEW_GRANT_ALIAS, JOIN.LEFT_OUTER,
                       on=(REVIEW_GRANT_ALIAS.work_order ==
                           ReviewWorkOrder.id))
                 .where(ReviewWorkOrder.can_review)
                 .order_by(ReviewWorkOrder.code))
        sql, _ = query.sql()
        self.assertEqual(sql.count('LEFT OUTER JOIN'), 1)
        self.assertEqual([wo.code for wo in query], ['WO-G1-GRANTED'])

    def test_join_without_on_derives_foreign_key_predicate(self):
        self.seed_three_groups()
        auto_hybrid = (
            hybrid_property(lambda self: False)
            .expression(lambda cls: Case(
                None,
                [(_review_checklist_match(REVIEW_GRANT_ALIAS), True)],
                default=False)))
        # No explicit on=: the binding derives the FK correlation.
        auto_hybrid.join(REVIEW_GRANT_ALIAS)
        ReviewWorkOrder.can_review_auto = auto_hybrid
        try:
            query = (ReviewWorkOrder.select()
                     .where(ReviewWorkOrder.can_review_auto)
                     .order_by(ReviewWorkOrder.code))
            sql, params = query.sql()
            self.assertIn(
                'LEFT OUTER JOIN "review_grant" AS "review_grant" '
                'ON ("review_grant"."work_order_id" = "t1"."id")', sql)
            self.assertEqual(params,
                             ['reviewer', 'lead', 'active', True, False])
            self.assertEqual([wo.code for wo in query], ['WO-G1-GRANTED'])
        finally:
            delattr(ReviewWorkOrder, 'can_review_auto')


class TestHybridContractReproRecord(TestCase):
    def test_reproduce_script_writes_aligned_record(self):
        import json
        import subprocess
        import sys
        import tempfile

        repo_root = Path(__file__).resolve().parents[1]
        script = repo_root / 'hybrid_review_contract' / 'reproduce.py'
        with tempfile.TemporaryDirectory(prefix='hybrid-contract-') as tmp:
            tmp_path = Path(tmp)
            record_db = tmp_path / 'records.sqlite3'
            json_path = tmp_path / 'record.json'
            md_path = tmp_path / 'report.md'
            proc = subprocess.run(
                [sys.executable, str(script),
                 '--record-db', str(record_db),
                 '--json', str(json_path),
                 '--md', str(md_path)],
                cwd=str(repo_root), capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(json_path.read_text(encoding='utf-8'))
            self.assertTrue(report['aligned'])
            self.assertEqual(
                report['python_positive_codes'],
                report['sql_selected_codes'])
            groups = {case['code']: case['group'] for case in report['cases']}
            self.assertEqual(groups['WO-G1-GRANTED'],
                             'associated_authorized')
            self.assertEqual(groups['WO-G2-MISSING'], 'relation_missing')
            self.assertEqual(groups['WO-G3-UNAUTHORIZED'],
                             'relation_unauthorized')
            self.assertTrue(record_db.exists())
            self.assertTrue(md_path.exists())

