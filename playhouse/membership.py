"""
Time-limited, role-aware team memberships built on ``ManyToManyField``.

A plain :class:`ManyToManyField` records only the presence or absence of a
join row. Team membership usually also needs a role, an effective date and an
expiry date, while invitations are created before they become effective.

This module keeps identity rows (e.g. ``Member``) separate from the join table
(e.g. ``Membership``). The join table stores role, dates and approval state.
The relation keeps the familiar Peewee M2M API on both sides, but defaults to
rows that are approved and effective at a fixed moment::

    class Member(Model):
        name = CharField()

    class Membership(Model):
        member = ForeignKeyField(Member, backref='memberships')
        team = ForeignKeyField(Team, backref='memberships')
        role = CharField()
        starts_on = DateTimeField()
        ends_on = DateTimeField(null=True)
        approved = BooleanField(default=False)

    through = DeferredThroughModel()

    class Team(Model):
        name = CharField()
        members = EffectiveManyToManyField(
            Member, through_model=through,
            start_field='starts_on', end_field='ends_on',
            approved_field='approved')

    through.set_model(Membership)

Accessing ``team.members`` iterates effective members. Accessing
``member.teams`` uses the same time window in the other direction::

    team.members                    # effective Member instances
    team.members.at(moment)         # effective at a fixed moment
    team.members.pending            # unapproved Membership rows (admin view)
    team.members.all                # every Membership row for this team

    team.members.add(member, role='admin',
                     starts_on=datetime(2026, 1, 1),
                     ends_on=datetime(2026, 2, 1), approved=True)
    team.members.remove(member)
    team.members.clear()

    team.members.approve([membership1, membership2])  # atomic batch

The optional :class:`MembershipService` exposes the same read/write operations
without installing descriptors, which is useful for existing schemas.
"""
import datetime

from peewee import DeferredThroughModel
from peewee import ManyToManyField
from peewee import ManyToManyFieldAccessor
from peewee import Model
from peewee import ModelSelect
from peewee import SQL


def _now():
    return datetime.datetime.now()


def _pending_value(approved_value):
    if approved_value is True:
        return False
    if approved_value is False:
        return True
    if isinstance(approved_value, str):
        return 'invited' if approved_value != 'invited' else 'pending'
    return None


def _and_all(clauses):
    expression = clauses[0]
    for clause in clauses[1:]:
        expression = expression & clause
    return expression


def _window_expression(through, start_field, end_field, approved_field, moment,
                       approved=True):
    """Predicate for approved rows active at a moment (``[start, end)``)."""
    start = getattr(through, start_field)
    end = getattr(through, end_field)
    clauses = [start <= moment]
    if end is not None:
        clauses.append((end.is_null()) | (end > moment))
    if approved_field is not None:
        clauses.append(getattr(through, approved_field) == approved)
    return _and_all(clauses)


def _pending_expression(through, approved_field, approved_value=True,
                        pending_value=None):
    if approved_field is None:
        return SQL('0 = 1')
    field = getattr(through, approved_field)
    if pending_value is not None:
        return field == pending_value
    return field != approved_value


class MembershipError(Exception):
    """Base class for membership errors."""


class UnsavedMemberError(MembershipError, ValueError):
    """Raised when a relation is accessed from a model without a primary key."""


class MembershipRelation(object):
    """Instance-bound view over a membership join table.

    Iterating, ``len()`` and unknown query methods (``order_by``, ``where``,
    etc.) operate on the effective related rows. Explicit properties expose
    the other read scopes.
    """

    def __init__(self, instance, field, accessor):
        self._instance = instance
        self.field = field
        self.accessor = accessor
        self.model = accessor.model
        self.rel_model = accessor.rel_model
        self.through_model = field.through_model
        self.src_fk = accessor.src_fk
        self.dest_fk = accessor.dest_fk
        self.start_field = field.start_field
        self.end_field = field.end_field
        self.approved_field = field.approved_field
        self.role_field = field.role_field
        self.approved_value = field.approved_value
        self.pending_value = field.pending_value
        self._validate_through_fields()

    # -- helpers ---------------------------------------------------------
    def _validate_through_fields(self):
        for name in (self.start_field, self.end_field, self.approved_field,
                     self.role_field):
            if name is not None and name not in self.through_model._meta.fields:
                available = sorted(self.through_model._meta.fields)
                raise MembershipError(
                    'Through model "%s" has no field %r (available: %s).'
                    % (self.through_model.__name__, name, available))

    def _src_id(self):
        src_id = getattr(self._instance, self.src_fk.rel_field.name)
        if src_id is None and self.field._prevent_unsaved:
            raise UnsavedMemberError(
                'Cannot access many-to-many "%s" on unsaved instance "%s".'
                % (self.accessor.field, self._instance))
        return src_id

    def _related_query(self, state='effective', moment=None, rel_model=None):
        moment = _now() if moment is None else moment
        through = self.through_model
        rel_model = self.rel_model if rel_model is None else rel_model
        query = (rel_model
                 .select(rel_model)
                 .join(through)
                 .where(self.src_fk == self._src_id()))
        if state == 'effective':
            query = query.where(_window_expression(
                through, self.start_field, self.end_field,
                self.approved_field, moment, self.approved_value))
        elif state == 'pending':
            query = query.where(_pending_expression(
                through, self.approved_field, self.approved_value,
                self.pending_value))
            query = query.where(getattr(through, self.start_field) >= moment)
            if self.end_field is not None:
                end = getattr(through, self.end_field)
                query = query.where((end.is_null()) | (end >= moment))
        elif state == 'all':
            pass
        else:
            raise ValueError('Unknown membership state: %r.' % state)
        if state != 'all':
            query = query.distinct()
        return query

    def _through_query(self, state='effective', moment=None):
        moment = _now() if moment is None else moment
        through = self.through_model
        query = self.through_model.select().where(
            self.src_fk == self._src_id())
        if state == 'effective':
            query = query.where(_window_expression(
                through, self.start_field, self.end_field,
                self.approved_field, moment, self.approved_value))
        elif state == 'pending':
            query = query.where(_pending_expression(
                through, self.approved_field, self.approved_value,
                self.pending_value))
        elif state != 'all':
            raise ValueError('Unknown membership state: %r.' % state)
        return query

    # -- read scopes -----------------------------------------------------
    @property
    def effective(self):
        return self._related_query('effective')

    @property
    def pending(self):
        """Unapproved join rows, suitable for an administrator's queue."""
        return self._through_query('pending')

    @property
    def all(self):
        return self._through_query('all')

    @property
    def memberships(self):
        """Effective join rows, including role and dates."""
        return self._through_query('effective')

    def at(self, moment, model=None):
        return self._related_query('effective', moment, model)

    def pending_at(self, moment):
        return self._related_query('pending', moment)

    def role_of(self, other, moment=None):
        """Return the effective role for ``other`` at ``moment``, or ``None``.

        Only approved rows whose ``[start, end)`` window contains the moment
        are considered.
        """
        roles = self.roles_of(other, moment)
        if not roles:
            return None
        return roles[0] if len(roles) == 1 else roles

    def roles_of(self, other, moment=None):
        """Return effective roles for ``other``, ordered by role."""
        moment = _now() if moment is None else moment
        rel_id = (getattr(other, self.dest_fk.rel_field.name)
                  if isinstance(other, Model) else other)
        role_field = getattr(self.through_model, self.role_field)
        return [getattr(row, self.role_field) for row in
                self._through_query('effective', moment)
                .where(self.dest_fk == rel_id)
                .order_by(role_field)]

    def status(self, membership, moment=None):
        """Classify a join row as effective, invited, scheduled or expired."""
        moment = _now() if moment is None else moment
        start = getattr(membership, self.start_field)
        end = (getattr(membership, self.end_field)
               if self.end_field is not None else None)
        if self.approved_field is not None:
            approved = getattr(membership, self.approved_field)
            if approved != self.approved_value:
                return 'invited'
        if end is not None and end <= moment:
            return 'expired'
        if start > moment:
            return 'scheduled'
        return 'effective'

    def has_role(self, other, *roles, **kwargs):
        """Whether ``other`` has one of ``roles`` effective at ``moment``."""
        moment = kwargs.pop('moment', None)
        return any(role in self.roles_of(other, moment) for role in roles)

    # -- proxying to the effective query ---------------------------------
    def __iter__(self):
        return iter(self.effective)

    def __len__(self):
        return self.effective.count()

    def __getitem__(self, item):
        return self.effective[item]

    def __getattr__(self, attr):
        if attr.startswith('__'):
            raise AttributeError(attr)
        return getattr(self.effective, attr)

    # -- mutations ------------------------------------------------------
    def _insert(self, rel_id, **data):
        start = getattr(self.through_model, self.start_field)
        values = {
            self.src_fk.name: self._src_id(),
            self.dest_fk.name: rel_id,
            start.name: data.pop('starts_on', None) or _now(),
        }
        if self.end_field is not None:
            end = getattr(self.through_model, self.end_field)
            values[end.name] = data.pop('ends_on', None)
        if self.approved_field is not None:
            approved = getattr(self.through_model, self.approved_field)
            values[approved.name] = data.pop('approved', self.approved_value)
        values.update(data)
        return self.through_model.create(**values)

    def add(self, value, clear_existing=False, **data):
        """Add related rows with role/lifetime metadata.

        ``value`` may be a model, a list of models or primary keys, or a
        query. For per-row metadata pass ``through_data``, a list matching
        ``value``. Otherwise the same ``data`` is used for every inserted row.
        """
        if clear_existing:
            self.clear()

        if isinstance(value, ModelSelect):
            rows = list(value)
        elif isinstance(value, (list, tuple, set, frozenset)):
            rows = list(value)
        else:
            rows = [value]

        through_data = data.pop('through_data', None)
        if through_data is None:
            through_data = [{} for _ in rows]

        for obj, extra in zip(rows, through_data):
            rel_id = (getattr(obj, self.dest_fk.rel_field.name)
                      if isinstance(obj, Model) else obj)
            params = dict(data)
            params.update(extra)
            self._insert(rel_id, **params)

    def remove(self, value):
        source = self._src_id()
        if isinstance(value, ModelSelect):
            dest_ids = list(value.scalars())
        elif isinstance(value, (list, tuple, set, frozenset)):
            dest_ids = [getattr(item, self.dest_fk.rel_field.name)
                        if isinstance(item, Model) else item
                        for item in value]
        else:
            dest_ids = [getattr(value, self.dest_fk.rel_field.name)
                        if isinstance(value, Model) else value]
        if not dest_ids:
            return 0
        return (self.through_model
                .delete()
                .where((self.src_fk == source) &
                       (self.dest_fk << dest_ids))
                .execute())

    def clear(self):
        return (self.through_model
                .delete()
                .where(self.src_fk == self._src_id())
                .execute())

    def approve(self, memberships):
        """Approve join rows atomically and update the in-memory instances."""
        result, originals = _approve(
            self.through_model, self.approved_field, memberships,
            self.approved_value)
        _refresh(originals, result)
        return result

    def invite(self, member, role, starts_on=None, ends_on=None, **data):
        """Create an unapproved invitation in this relation's scope."""
        params = {self.role_field: role}
        params.update(data)
        relation = MembershipRelation(self._instance, self.field, self.accessor)
        rel_id = getattr(member, self.dest_fk.rel_field.name)
        return relation._insert(rel_id, starts_on=starts_on,
                                ends_on=ends_on,
                                approved=self.pending_value, **params)


def _refresh(originals, fresh_rows):
    by_pk = {row._pk: row for row in fresh_rows}
    for original in originals:
        fresh = by_pk.get(original._pk)
        if fresh is not None:
            original.__data__.update(fresh.__data__)
            original._dirty.clear()


def _approve(through, approved_field, memberships, approved_value=True):
    if approved_field is None:
        raise MembershipError(
            'Cannot approve memberships without an approval field.')
    originals = ([memberships] if isinstance(memberships, Model)
                 else list(memberships))
    if not originals:
        return ([], originals)
    if any(not isinstance(m, through) for m in originals):
        raise MembershipError('All memberships must belong to "%s".' % through)

    pks = [m._pk for m in originals]
    if any(pk is None for pk in pks):
        raise MembershipError('Cannot approve unsaved membership rows.')

    pk = through._meta.primary_key
    with through._meta.database.atomic():
        count = (through
                 .update(**{approved_field: approved_value})
                 .where(pk << pks)
                 .execute())
        if count != len(pks):
            raise MembershipError(
                'Unable to approve %s membership rows (updated %s).'
                % (len(pks), count))
    return list(through.select().where(pk << pks)), originals


class EffectiveManyToManyFieldAccessor(ManyToManyFieldAccessor):
    def __get__(self, instance, instance_type=None):
        if instance is not None:
            return MembershipRelation(instance, self.field, self)
        return self.field

    def __set__(self, instance, value):
        relation = MembershipRelation(instance, self.field, self)
        relation.add(value, clear_existing=True)


class EffectiveManyToManyField(ManyToManyField):
    """A ``ManyToManyField`` with role and time-window metadata on the join.

    :param Model model: related model.
    :param str start_field: join-model field with the start timestamp.
    :param str end_field: join-model nullable end timestamp.
    :param str approved_field: optional join-model approval field.
    :param str role_field: join-model field holding the role name.
    :param approved_value: value that marks an approved row in
        ``approved_field``. Defaults to ``True`` for a boolean field. Pending
        rows are created with ``False`` (boolean) or ``'invited'`` (string).

    An explicit ``through_model`` is required because the extra columns cannot
    be inferred. Both directions share the same field metadata.
    """

    accessor_class = EffectiveManyToManyFieldAccessor

    def __init__(self, model, start_field='starts_on', end_field='ends_on',
                 approved_field=None, role_field='role', approved_value=True,
                 pending_value=None, **kwargs):
        self.start_field = start_field
        self.end_field = end_field
        self.approved_field = approved_field
        self.role_field = role_field
        self.approved_value = approved_value
        self.pending_value = (_pending_value(approved_value)
                              if pending_value is None else pending_value)
        super(EffectiveManyToManyField, self).__init__(model, **kwargs)

    def bind(self, model, name, set_attribute=True):
        if isinstance(self._through_model, DeferredThroughModel):
            self._through_model.set_field(model, self, name)
            return
        super(EffectiveManyToManyField, self).bind(model, name, set_attribute)
        if self._is_backref or self.backref in ('+', '!'):
            return
        existing = self.rel_model._meta.manytomany.get(self.backref)
        if isinstance(existing, EffectiveManyToManyField):
            return
        mirror = EffectiveManyToManyField(
            self.model,
            start_field=self.start_field,
            end_field=self.end_field,
            approved_field=self.approved_field,
            role_field=self.role_field,
            approved_value=self.approved_value,
            backref=name,
            through_model=self.through_model,
            _is_backref=True)
        self.rel_model._meta.add_field(self.backref, mirror)

    def _create_through_model(self):
        raise MembershipError(
            'EffectiveManyToManyField requires an explicit through_model '
            'containing the start/end/approval fields.')

    def get_through_model(self):
        return self.through_model


class MembershipService(object):
    """Service API for schemas that do not install relation descriptors.

    :param Model through_model: join model.
    :param str member_fk: join-model foreign-key name for the member side.
    :param str team_fk: join-model foreign-key name for the team side.
    :param str start_field: join-model start timestamp field.
    :param str end_field: join-model nullable end timestamp field.
    :param str approved_field: join-model approval field.
    :param str role_field: join-model role field.
    :param approved_value: value marking an approved row.

    All reads apply the same effective window regardless of direction.
    """

    def __init__(self, through_model, member_fk='member', team_fk='team',
                 start_field='starts_on', end_field='ends_on',
                 approved_field='approved', role_field='role',
                 approved_value=True, pending_value=None):
        self.through_model = through_model
        self.member_fk_name = member_fk
        self.team_fk_name = team_fk
        self.start_field = start_field
        self.end_field = end_field
        self.approved_field = approved_field
        self.role_field = role_field
        self.approved_value = approved_value
        self.pending_value = (_pending_value(approved_value)
                              if pending_value is None else pending_value)
        self._validate_through_fields()

    def _validate_through_fields(self):
        Through = self.through_model
        for name in (self.member_fk_name, self.team_fk_name,
                     self.start_field, self.end_field, self.approved_field,
                     self.role_field):
            if name is not None and name not in Through._meta.fields:
                raise MembershipError(
                    'Through model "%s" has no field %r (available: %s).'
                    % (Through.__name__, name, sorted(Through._meta.fields)))

    @property
    def member_fk(self):
        return getattr(self.through_model, self.member_fk_name)

    @property
    def team_fk(self):
        return getattr(self.through_model, self.team_fk_name)

    def _window(self, moment):
        return _window_expression(
            self.through_model, self.start_field, self.end_field,
            self.approved_field, moment, self.approved_value)

    def _pending(self):
        return _pending_expression(
            self.through_model, self.approved_field, self.approved_value,
            self.pending_value)

    def for_team(self, team, moment=None):
        """Effective members of ``team``."""
        moment = _now() if moment is None else moment
        member_model = self.member_fk.rel_model
        return (member_model
                .select()
                .join(self.through_model,
                      on=(self.member_fk == self.member_fk.rel_field))
                .where((self.team_fk == team) & self._window(moment))
                .switch(member_model))

    def for_member(self, member, moment=None):
        """Teams in which ``member`` has an effective role."""
        moment = _now() if moment is None else moment
        team_model = self.team_fk.rel_model
        return (team_model
                .select()
                .join(self.through_model,
                      on=(self.team_fk == self.team_fk.rel_field))
                .where((self.member_fk == member) & self._window(moment))
                .switch(team_model))

    def team_memberships(self, team, moment=None):
        moment = _now() if moment is None else moment
        return (self.through_model
                .select()
                .where((self.team_fk == team) & self._window(moment)))

    def member_memberships(self, member, moment=None):
        moment = _now() if moment is None else moment
        return (self.through_model
                .select()
                .where((self.member_fk == member) & self._window(moment)))

    def pending_for_team(self, team):
        return (self.through_model
                .select()
                .where((self.team_fk == team) & self._pending()))

    def pending_for_member(self, member):
        return (self.through_model
                .select()
                .where((self.member_fk == member) & self._pending()))

    def invite(self, team, member, role, starts_on, ends_on=None, **data):
        values = {
            self.member_fk_name: member,
            self.team_fk_name: team,
            self.role_field: role,
            self.start_field: starts_on,
        }
        if self.end_field is not None:
            values[self.end_field] = ends_on
        if self.approved_field is not None:
            values[self.approved_field] = self.pending_value
        values.update(data)
        return self.through_model.create(**values)

    def approve(self, memberships):
        result, originals = _approve(self.through_model, self.approved_field,
                                     memberships, self.approved_value)
        _refresh(originals, result)
        return result
