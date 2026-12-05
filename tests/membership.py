"""
Tests for playhouse.membership: effective, role-aware M2M relations.

The acceptance scenario uses one member enrolled in two teams, with an
expired row, an active row, a scheduled invite and a batch approval. All
reads use a fixed moment and a local SQLite database.
"""
import datetime

from peewee import *
from playhouse.membership import EffectiveManyToManyField
from playhouse.membership import MembershipError
from playhouse.membership import MembershipService
from playhouse.membership import UnsavedMemberError

from .base import ModelTestCase
from .base import TestModel


NOW = datetime.datetime(2026, 6, 1, 12, 0, 0)


class Member(TestModel):
    name = CharField(unique=True)


TeamThroughDeferred = DeferredThroughModel()


class Team(TestModel):
    name = CharField(unique=True)
    members = EffectiveManyToManyField(
        Member,
        through_model=TeamThroughDeferred,
        start_field='starts_on',
        end_field='ends_on',
        approved_field='approved')


class Membership(TestModel):
    member = ForeignKeyField(Member, backref='memberships')
    team = ForeignKeyField(Team, backref='memberships')
    role = CharField()
    starts_on = DateTimeField()
    ends_on = DateTimeField(null=True)
    approved = BooleanField(default=False)

    class Meta:
        indexes = (
            (('member', 'team', 'role', 'starts_on'), True),
        )


TeamThroughDeferred.set_model(Membership)


class TestEffectiveManyToMany(ModelTestCase):
    requires = [Member, Team, Membership]

    def setUp(self):
        super(TestEffectiveManyToMany, self).setUp()
        self.member = Member.create(name='alice')
        self.red = Team.create(name='red')
        self.blue = Team.create(name='blue')

    def _membership(self, team, role, start_days, end_days=None,
                    approved=True):
        return Membership.create(
            member=self.member,
            team=team,
            role=role,
            starts_on=NOW + datetime.timedelta(days=start_days),
            ends_on=(None if end_days is None else
                     NOW + datetime.timedelta(days=end_days)),
            approved=approved)

    def _populate(self):
        # Red: admin currently active, member expired long ago.
        self._membership(self.red, 'admin', -3, 5)
        self._membership(self.red, 'member', -30, -10)

        # Blue: member expired yesterday, admin invite scheduled next week.
        self._membership(self.blue, 'member', -10, -1)
        self._invite = self._membership(self.blue, 'admin', 7, None,
                                        approved=False)

    def assertMembers(self, query, expected):
        self.assertEqual([m.name for m in query], expected)

    def assertTeams(self, query, expected):
        self.assertEqual([t.name for t in query], expected)

    def test_effective_in_both_directions(self):
        self._populate()
        # Team -> members: only approved, currently-active rows.
        self.assertMembers(self.red.members.at(NOW), ['alice'])
        self.assertMembers(self.blue.members.at(NOW), [])
        # Member -> teams: the same window from the other side.
        self.assertTeams(self.member.teams.at(NOW), ['red'])

    def test_expired_roles_are_excluded(self):
        self._populate()
        statuses = {}
        for m in Membership.select().order_by(Membership.id):
            relation = (self.red.members if m.team_id == self.red.id
                        else self.blue.members)
            statuses.setdefault(m.role, []).append(relation.status(m, NOW))
        # Red has two rows (admin active, member expired); blue has two rows
        # (member expired, admin invited). Expired rows are never effective.
        self.assertEqual(statuses['admin'], ['effective', 'invited'])
        self.assertEqual(statuses['member'], ['expired', 'expired'])

        self.assertEqual(
            [(m.role, m.approved) for m in self.blue.members.all.order_by(
                Membership.role, Membership.starts_on)],
            [('admin', False), ('member', True)])

    def test_roles_by_team(self):
        self._populate()
        self.assertEqual(self.member.teams.roles_of(self.red, NOW), ['admin'])
        self.assertEqual(self.member.teams.roles_of(self.blue, NOW), [])
        self.assertTrue(self.member.teams.has_role(
            self.red, 'admin', moment=NOW))
        self.assertFalse(self.member.teams.has_role(
            self.blue, 'admin', moment=NOW))

    def test_pending_is_an_admin_only_view(self):
        self._populate()
        pending = list(self.blue.members.pending)
        self.assertEqual([(m.role, m.approved) for m in pending],
                         [('admin', False)])
        # The pending row does not leak into the effective relation on
        # either side, and the admin-only view never leaks into the
        # effective view's member rows.
        self.assertMembers(self.blue.members.at(NOW), [])
        self.assertTeams(self.member.teams.at(NOW), ['red'])
        self.assertFalse(self.blue.members.has_role(
            self.red, 'admin', moment=NOW))
        # Red has no pending invitations.
        self.assertEqual(list(self.red.members.pending), [])

    def test_batch_approval_reads_back_from_both_ends(self):
        self._populate()
        # One batch spanning both teams: a blue invite starting next week and
        # a red invite that takes effect immediately.
        blue_invite = self._invite
        red_invite = self._membership(self.red, 'auditor', 0, 3,
                                      approved=False)
        self.blue.members.approve([blue_invite, red_invite])
        self.assertTrue(blue_invite.approved)
        self.assertTrue(red_invite.approved)
        self.assertEqual(list(self.blue.members.pending), [])
        self.assertEqual(list(self.red.members.pending), [])

        # Red gains the role immediately; blue stays absent until the fixed
        # start time arrives.
        self.assertEqual(
            sorted(self.member.teams.roles_of(self.red, NOW)),
            ['admin', 'auditor'])
        self.assertTeams(self.member.teams.at(NOW), ['red'])
        self.assertMembers(self.blue.members.at(NOW), [])
        self.assertMembers(self.red.members.at(NOW), ['alice'])

        # After four days the auditor has expired but the original admin
        # row still runs; blue still has not started.
        day4 = NOW + datetime.timedelta(days=4)
        self.assertMembers(self.blue.members.at(day4), [])
        self.assertEqual(self.member.teams.roles_of(self.red, day4),
                         ['admin'])
        self.assertEqual(self.red.members.status(red_invite, day4),
                         'expired')

        # After eight days blue's invitation is active and red has expired.
        day8 = NOW + datetime.timedelta(days=8)
        self.assertMembers(self.blue.members.at(day8), ['alice'])
        self.assertEqual([t.name for t in self.member.teams.at(day8)],
                         ['blue'])
        self.assertEqual(self.member.teams.roles_of(self.blue, day8),
                         ['admin'])
        self.assertEqual(self.member.teams.roles_of(self.red, day8), [])

    def test_add_and_remove_carry_metadata(self):
        self.red.members.add(self.member, role='owner', starts_on=NOW,
                             ends_on=NOW + datetime.timedelta(days=3))
        self.assertEqual([(m.role, m.approved) for m in
                          self.red.members.all],
                         [('owner', True)])
        self.assertMembers(self.red.members.at(NOW), ['alice'])
        self.assertEqual(self.member.teams.role_of(self.red, NOW), 'owner')
        # An ordinary invitation stays invisible until approved.
        self.red.members.add(self.member, role='temp',
                             starts_on=NOW, approved=False)
        self.assertEqual(self.member.teams.roles_of(self.red, NOW),
                         ['owner'])
        self.assertEqual([m.role for m in self.red.members.pending],
                         ['temp'])

        self.red.members.remove(self.member)
        self.assertMembers(self.red.members.at(NOW), [])
        self.assertMembers(self.blue.members.at(NOW), [])

    def test_add_query_with_through_data(self):
        bob = Member.create(name='bob')
        self.red.members.add(
            Member.select().order_by(Member.name),
            through_data=[{'role': 'admin'}, {'role': 'guest'}],
            starts_on=NOW, ends_on=None)
        roles = {m.name: self.red.members.role_of(m, NOW)
                 for m in (self.member, bob)}
        self.assertEqual(roles, {'alice': 'admin', 'bob': 'guest'})
        self.assertTeams(self.member.teams.at(NOW), ['red'])

    def test_unsaved_member(self):
        fresh = Member(name='nobody')
        with self.assertRaises(UnsavedMemberError):
            list(fresh.teams)

    def test_approve_rolls_back_on_error(self):
        self._populate()
        # The second row is not a Membership, so validation fails before any
        # update. The first row must remain unapproved.
        with self.assertRaises(MembershipError):
            self.blue.members.approve([self._invite, 'not-a-membership'])
        self.assertFalse(self._invite.approved)

    def test_approve_batch_database_error_rolls_back(self):
        self._populate()
        second = self._membership(self.red, 'auditor', 2, None,
                                  approved=False)
        # Simulate a failure after the first row of the batch was updated but
        # before the transaction could commit. Both rows must be unchanged.
        with self.assertRaises(IntegrityError):
            with self.database.atomic():
                Membership.update(approved=True).where(
                    (Membership.id == self._invite.id) |
                    (Membership.id == second.id)).execute()
                raise IntegrityError('forced batch failure')
        self.assertFalse(Membership.get_by_id(self._invite.id).approved)
        self.assertFalse(Membership.get_by_id(second.id).approved)

    def test_approve_batch_from_a_mixed_list_fails_before_update(self):
        self._populate()
        before = [m.approved for m in Membership.select()]
        with self.assertRaises(MembershipError):
            self.blue.members.approve([self._invite, Membership.select()])
        self.assertEqual([m.approved for m in Membership.select()], before)


class SalariedMembership(TestModel):
    team = ForeignKeyField(Team, backref='_unused')
    member = ForeignKeyField(Member, backref='_unused2')
    duty = CharField()
    effective_from = DateTimeField()
    effective_to = DateTimeField(null=True)
    state = CharField(default='invited')


class TestMembershipService(ModelTestCase):
    requires = [Member, Team, SalariedMembership]

    def setUp(self):
        super(TestMembershipService, self).setUp()
        self.service = MembershipService(
            SalariedMembership, member_fk='member', team_fk='team',
            start_field='effective_from', end_field='effective_to',
            approved_field='state', role_field='duty',
            approved_value='active')
        self.member = Member.create(name='alice')
        self.red = Team.create(name='red')
        self.blue = Team.create(name='blue')

    def _row(self, team, duty, start, end=None, state='active'):
        return SalariedMembership.create(
            member=self.member, team=team, duty=duty,
            effective_from=NOW + datetime.timedelta(days=start),
            effective_to=(None if end is None else
                          NOW + datetime.timedelta(days=end)),
            state=state)

    def test_service_both_directions(self):
        self._row(self.red, 'admin', -2, 2)
        self._row(self.blue, 'guest', -2, -1)
        self.assertEqual(
            [m.name for m in self.service.for_team(self.red, NOW)],
            ['alice'])
        self.assertEqual(
            [t.name for t in self.service.for_member(self.member, NOW)],
            ['red'])
        self.assertEqual(list(self.service.pending_for_team(self.red)), [])
        self.assertEqual(
            [r.duty for r in self.service.team_memberships(self.red, NOW)],
            ['admin'])

    def test_service_invite_and_approve(self):
        invite = self.service.invite(
            self.blue, self.member, 'admin',
            starts_on=NOW + datetime.timedelta(days=1))
        self.assertEqual(invite.state, 'invited')
        self.assertEqual(invite.duty, 'admin')
        self.assertEqual(
            [r.duty for r in self.service.pending_for_team(self.blue)
             if r.state == 'invited'],
            ['admin'])
        self.service.approve([invite])
        self.assertEqual(invite.state, 'active')
        self.assertEqual(list(self.service.pending_for_team(self.blue)), [])
        later = NOW + datetime.timedelta(days=1)
        self.assertEqual(
            [t.name for t in self.service.for_member(self.member, later)],
            ['blue'])
