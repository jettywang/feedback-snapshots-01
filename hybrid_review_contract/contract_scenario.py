"""Reference scenario: align the Python and SQL paths of a review-permission
hybrid property.

Business story (see ``hybrid_review_contract/CONTRACT.md``):

* ``WorkOrder`` (工单) exposes ``can_review`` (能否复核) as a hybrid property.
* The single-record view calls the Python getter (``wo.can_review``).
* The team list filters with the same attribute
  (``WorkOrder.select().where(WorkOrder.can_review)``), which evaluates the
  class-level SQL expression.
* The permission decision depends on an association table ``ReviewGrant``
  (复核关联/授权行).  The SQL expression declares that aliased association via
  the official entry point ``@hybrid_property.join(alias_handle, on=...)``;
  ``peewee.ModelSelect`` materializes the aliased ``LEFT OUTER JOIN``
  automatically when the hybrid expression is referenced.

The permission checklist is defined once (``ReviewChecklist``) and consumed by
both paths, so the two entry points explain the same policy.  The three
required groups are seeded explicitly:

* ``associated_authorized``       有关联且获准 (G1) -> True / selected
* ``relation_missing``            关系缺失     (G2) -> False / not selected
* ``relation_unauthorized``        已有关系但未获准 (G3) -> False / not selected

The module builds its schema on an in-memory SQLite database via
:func:`build_scenario`; :func:`run_cross_check` returns the full evidence
record consumed by ``reproduce.py`` and the pytest regression.
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

from peewee import Case, CharField, ForeignKeyField, Model, SqliteDatabase
from playhouse.hybrid import hybrid_property


REPO_ROOT = Path(__file__).resolve().parents[1]
RECORDS_DIR = Path(__file__).resolve().parent / 'records'

# --- The single permission checklist shared by the Python and SQL paths. ----
REVIEW_PERMISSION = 'workorder.review'

# role -> permission codes granted by an effective association row.
ROLE_PERMISSIONS = {
    'reviewer': frozenset({REVIEW_PERMISSION}),
    'lead': frozenset({REVIEW_PERMISSION, 'workorder.approve'}),
    'intern': frozenset(),
}

# Only association rows in an effective status confer permission.
EFFECTIVE_STATUSES = ('active',)

# Roles that hold the required review permission (ordered for stable snapshots).
AUTHORIZED_ROLES = ('reviewer', 'lead')

# The three independently-decided result groups from the prompt.
GROUP_GRANTED = 'associated_authorized'
GROUP_MISSING = 'relation_missing'
GROUP_UNAUTHORIZED = 'relation_unauthorized'

GROUP_LABELS_ZH = {
    GROUP_GRANTED: '有关联且获准',
    GROUP_MISSING: '关系缺失',
    GROUP_UNAUTHORIZED: '已有关系但未获准',
}

# Canonical three-group fixture (one association state per work order).
CANONICAL_FIXTURES = [
    {
        'code': 'WO-G1-GRANTED',
        'title': 'G1 有关联且获准',
        'group': GROUP_GRANTED,
        'expected': True,
        'grants': [('reviewer', 'active')],
    },
    {
        'code': 'WO-G2-MISSING',
        'title': 'G2 关系缺失',
        'group': GROUP_MISSING,
        'expected': False,
        'grants': [],
    },
    {
        'code': 'WO-G3-UNAUTHORIZED',
        'title': 'G3 已有关系但未获准',
        'group': GROUP_UNAUTHORIZED,
        'expected': False,
        'grants': [('intern', 'active')],
    },
]

# Extra robustness cases (second authorized role, non-effective status, and a
# fan-out association with one matching row).
EXTRA_FIXTURES = [
    {
        'code': 'WO-G4-LEAD',
        'title': 'G4 组长角色获准',
        'group': GROUP_GRANTED,
        'expected': True,
        'grants': [('lead', 'active')],
    },
    {
        'code': 'WO-G5-PENDING',
        'title': 'G5 复核员待生效',
        'group': GROUP_UNAUTHORIZED,
        'expected': False,
        'grants': [('reviewer', 'pending')],
    },
    {
        'code': 'WO-G6-MULTI-GRANT',
        'title': 'G6 多条关联一条获准',
        'group': GROUP_GRANTED,
        'expected': True,
        'grants': [('intern', 'active'), ('reviewer', 'active')],
    },
]

FIXTURES = CANONICAL_FIXTURES + EXTRA_FIXTURES
FIXTURE_BY_CODE = {spec['code']: spec for spec in FIXTURES}


class ReviewChecklist:
    """The permission policy, defined once for both evaluation channels."""

    required_permission = REVIEW_PERMISSION
    role_permissions = ROLE_PERMISSIONS
    effective_statuses = EFFECTIVE_STATUSES
    authorized_roles = AUTHORIZED_ROLES

    def grant_matches(self, role, status):
        """Independent per-association-row decision against the checklist."""
        return (status in self.effective_statuses and
                self.required_permission
                in self.role_permissions.get(role, frozenset()))

    def python_allows(self, work_order):
        """Python path: decide from the loaded association inputs."""
        return any(self.grant_matches(grant.role, grant.status)
                   for grant in work_order.review_grants)

    def classify_rows(self, grant_rows):
        """Classify a work order from its raw association input rows."""
        if not grant_rows:
            return GROUP_MISSING
        if any(self.grant_matches(row['role'], row['status'])
               for row in grant_rows):
            return GROUP_GRANTED
        return GROUP_UNAUTHORIZED

    def sql_match(self, alias):
        """SQL predicate over the aliased association (checklist-derived)."""
        return (alias.role.in_(self.authorized_roles) &
                alias.status.in_(self.effective_statuses))

    def sql_can_review(self, alias):
        """Strict normalized SQL boolean.

        A LEFT OUTER JOIN exposes NULL grant columns for missing relations;
        the raw conjunction is then SQL NULL (three-valued logic).  The CASE
        normalizes every non-true result to ``False`` so the SQL expression
        has the same ``bool`` value domain as the Python getter.
        """
        return Case(None, [(self.sql_match(alias), True)], default=False)


def build_scenario(database=None):
    """Create the schema on an in-memory (or supplied) database and seed it."""
    db = database or SqliteDatabase(':memory:')

    class BaseModel(Model):
        class Meta:
            database = db

    class WorkOrder(BaseModel):
        code = CharField(unique=True)
        title = CharField()

    class ReviewGrant(BaseModel):
        work_order = ForeignKeyField(
            WorkOrder, backref='review_grants', on_delete='CASCADE')
        role = CharField()
        status = CharField(default='active')

    # Stable alias used by BOTH the SQL expression and the join binding.
    grant_alias = ReviewGrant.alias('review_grant')
    checklist = ReviewChecklist()

    def can_review_fget(self):
        return checklist.python_allows(self)

    def can_review_expression(cls):
        return checklist.sql_can_review(grant_alias)

    # Official entry point: the hybrid carries its aliased association
    # declaration; list queries referencing WorkOrder.can_review get the
    # LEFT OUTER JOIN automatically.
    can_review = (
        hybrid_property(can_review_fget)
        .expression(can_review_expression)
        .join(grant_alias,
              on=(grant_alias.work_order == WorkOrder.id))
    )
    WorkOrder.can_review = can_review

    db.create_tables([WorkOrder, ReviewGrant])

    seeded = {}
    for spec in FIXTURES:
        work_order = WorkOrder.create(code=spec['code'], title=spec['title'])
        grant_rows = []
        for role, status in spec['grants']:
            grant = ReviewGrant.create(
                work_order=work_order, role=role, status=status)
            grant_rows.append({
                'id': grant.id,
                'work_order_id': work_order.id,
                'role': role,
                'status': status,
            })
        seeded[spec['code']] = {
            'work_order_id': work_order.id,
            'grant_rows': grant_rows,
        }

    return {
        'db': db,
        'WorkOrder': WorkOrder,
        'ReviewGrant': ReviewGrant,
        'grant_alias': grant_alias,
        'checklist': checklist,
        'descriptor': can_review,
        'seeded': seeded,
    }


def run_cross_check(scenario):
    """Run both evaluation channels and build the alignment evidence record."""
    import peewee

    work_order_model = scenario['WorkOrder']
    grant_alias = scenario['grant_alias']
    checklist = scenario['checklist']
    seeded = scenario['seeded']

    # ---- Path 1: direct single-record Python evaluation. ------------------
    python_cases = []
    python_positive = set()
    for work_order in (work_order_model.select()
                       .order_by(work_order_model.code)):
        grant_rows = [
            {'id': grant.id, 'role': grant.role, 'status': grant.status}
            for grant in work_order.review_grants
        ]
        python_value = bool(work_order.can_review)
        group = checklist.classify_rows(grant_rows)
        python_cases.append({
            'code': work_order.code,
            'work_order_id': work_order.id,
            'group': group,
            'group_zh': GROUP_LABELS_ZH[group],
            'association_input': grant_rows,
            'python_value': python_value,
        })
        if python_value:
            python_positive.add(work_order.code)

    # ---- Path 2a: the team list filter using the hybrid in WHERE. --------
    filter_query = (work_order_model
                   .select()
                   .where(work_order_model.can_review)
                   .order_by(work_order_model.code))
    filter_sql, filter_params = filter_query.sql()
    sql_selected = [wo.code for wo in filter_query]
    sql_positive = set(sql_selected)

    # ---- Path 2b: normalized SQL scalar projected per ticket. -------------
    scalar_query = (
        work_order_model
        .select(work_order_model.code,
                work_order_model.can_review.alias('sql_can_review'))
        .order_by(work_order_model.code)
    )
    scalar_sql, scalar_params = scalar_query.sql()
    scalar_rows = [
        {'code': code, 'sql_can_review': value}
        for code, value in scalar_query.tuples()
    ]
    scalar_by_code = {}
    for row in scalar_rows:
        scalar_by_code.setdefault(row['code'], []).append(
            int(row['sql_can_review'] or 0))

    # ---- The actual aliased join现场: real joined association rows. -------
    join_query = (
        work_order_model
        .select(
            work_order_model.code,
            work_order_model.id.alias('work_order_id'),
            grant_alias.id.alias('grant_id'),
            grant_alias.role.alias('role'),
            grant_alias.status.alias('status'),
        )
        .with_hybrid_joins(work_order_model.can_review)
        .order_by(work_order_model.code, grant_alias.id)
    )
    join_sql, join_params = join_query.sql()
    join_rows = [
        {
            'code': code,
            'work_order_id': wo_id,
            'grant_id': grant_id,
            'role': role,
            'status': status,
        }
        for code, wo_id, grant_id, role, status in join_query.tuples()
    ]
    join_by_code = {}
    for row in join_rows:
        join_by_code.setdefault(row['code'], []).append(row)

    # ---- Per-case comparison and difference explanation. -----------------
    cases = []
    all_aligned = True
    for python_case in python_cases:
        code = python_case['code']
        spec = FIXTURE_BY_CODE[code]
        expected = bool(spec['expected'])
        sql_is_selected = code in sql_positive
        scalar_values = scalar_by_code.get(code, [])
        sql_scalar = max(scalar_values) if scalar_values else None
        joined = join_by_code.get(code, [])
        seeded_rows = seeded[code]['grant_rows']

        python_matches_expected = python_case['python_value'] == expected
        sql_matches_expected = sql_is_selected == expected
        channels_agree = python_case['python_value'] == sql_is_selected
        case_aligned = (python_matches_expected and sql_matches_expected
                        and channels_agree)
        all_aligned = all_aligned and case_aligned

        if python_case['group'] == GROUP_GRANTED:
            explanation = (
                '关联行 %s 命中权限清单（角色在 %s 且状态为 %s）；Python 任一'
                '关联命中即 True，SQL 的 CASE 归一化为 1 且 WHERE 选中该工单，'
                '两条路径一致。'
                % (seeded_rows, AUTHORIZED_ROLES, EFFECTIVE_STATUSES)
            )
        elif python_case['group'] == GROUP_MISSING:
            explanation = (
                '没有任何 ReviewGrant 关联行；LEFT OUTER JOIN 后关联列全部为 '
                'NULL（实际 join 行 grant_id=%s），SQL 合取为三值 NULL，CASE '
                'ELSE 归一化为 0；Python 遍历空关联得到 False。两边取值相同，'
                '差异仅在取证层面：本案例缺少许可来源行。'
                % [row['grant_id'] for row in joined]
            )
        else:
            explanation = (
                '存在关联行 %s，但按权限清单独立判定不命中（角色/状态不在获准'
                '组合内）；Python 分类为 relation_unauthorized 且取值 False；'
                'SQL 谓词对真实列计算为假（非 NULL），CASE 归一化为 0，WHERE '
                '不选中。与“关系缺失”取值相同，但 join 现场保留了未获准的许可'
                '来源行，可据此解释差异。'
                % seeded_rows
            )

        cases.append({
            'code': code,
            'title': spec['title'],
            'group': python_case['group'],
            'group_zh': python_case['group_zh'],
            'expected': expected,
            'association_input': python_case['association_input'],
            'seeded_association_input': seeded_rows,
            'python_value': python_case['python_value'],
            'sql_scalar_values': scalar_values,
            'sql_scalar': sql_scalar,
            'sql_selected': sql_is_selected,
            'joined_rows': joined,
            'python_matches_expected': python_matches_expected,
            'sql_matches_expected': sql_matches_expected,
            'channels_agree': channels_agree,
            'aligned': case_aligned,
            'explanation': explanation,
        })

    sets_agree = python_positive == sql_positive
    aligned = all_aligned and sets_agree

    return {
        'question_id': 'FB-20261205-WORK-58525',
        'title': '混合属性的角色过滤在 Python 和 SQL 对齐',
        'generated_at': None,  # filled by the runner
        'versions': {
            'python': sys.version.split()[0],
            'peewee': peewee.__version__,
            'sqlite': sqlite3.sqlite_version,
        },
        'checklist': {
            'required_permission': REVIEW_PERMISSION,
            'role_permissions': {k: sorted(v)
                                 for k, v in ROLE_PERMISSIONS.items()},
            'effective_statuses': list(EFFECTIVE_STATUSES),
            'authorized_roles': list(AUTHORIZED_ROLES),
            'alias': 'review_grant',
            'join_type': 'LEFT OUTER',
            'python_contract': 'any association row matches the checklist -> strict bool',
            'sql_contract': 'CASE WHEN <checklist predicate over aliased join> THEN TRUE ELSE FALSE END',
        },
        'sql': {
            'filter': {'sql': filter_sql, 'params': filter_params},
            'scalar_projection': {'sql': scalar_sql,
                                  'params': scalar_params},
            'join_evidence': {'sql': join_sql, 'params': join_params},
        },
        'python_positive_codes': sorted(python_positive),
        'sql_selected_codes': sql_selected,
        'sets_agree': sets_agree,
        'cases': cases,
        'aligned': aligned,
    }
