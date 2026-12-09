from twisted.trial import unittest

from egress_cutover.forwarder import Egress, EgressRouter


OLD = Egress("old", "10.0.0.1", 9001)
NEW = Egress("new", "10.0.0.2", 9001)


class EgressRouterTests(unittest.TestCase):
    def test_initial_preference_and_health(self):
        router = EgressRouter([OLD, NEW], healthy={"old"})
        self.assertEqual(router.snapshot(), [OLD, NEW])
        self.assertEqual(router.healthy_names(), frozenset({"old"}))
        self.assertIs(router.select(), OLD)

    def test_select_skips_unhealthy_in_preference_order(self):
        router = EgressRouter([OLD, NEW], healthy={"new"})
        self.assertIs(router.select(), NEW)

    def test_select_none_when_no_healthy(self):
        router = EgressRouter([OLD, NEW])
        self.assertIsNone(router.select())

    def test_apply_preference_is_atomic_and_bumps_revision(self):
        router = EgressRouter([OLD, NEW], healthy={"old"})
        before = router.revision
        router.apply_preference([NEW, OLD], healthy={"new"})
        self.assertEqual(router.revision, before + 1)
        self.assertEqual(router.snapshot(), [NEW, OLD])
        self.assertEqual(router.healthy_names(), frozenset({"new"}))
        self.assertIs(router.select(), NEW)

    def test_apply_preference_rejects_duplicate_names(self):
        router = EgressRouter([OLD])
        self.assertRaises(
            ValueError,
            router.apply_preference,
            [Egress("old", "a", 1), Egress("old", "b", 2)],
        )

    def test_apply_preference_rejects_unknown_healthy(self):
        router = EgressRouter([OLD])
        self.assertRaises(
            ValueError, router.apply_preference, [OLD], healthy={"ghost"}
        )

    def test_mark_health_change_is_reported_once(self):
        router = EgressRouter([OLD, NEW])
        self.assertTrue(router.mark_health("old", True))
        self.assertFalse(router.mark_health("old", True))
        self.assertTrue(router.mark_health("old", False))
        self.assertEqual(router.healthy_names(), frozenset())

    def test_retired_egress_probe_is_ignored(self):
        router = EgressRouter([OLD, NEW])
        router.apply_preference([NEW])
        # A late result for the removed "old" address must not resurrect it.
        self.assertFalse(router.mark_health("old", True))
        self.assertNotIn("old", router.healthy_names())

    def test_probe_due_is_single_flight(self):
        router = EgressRouter([OLD])
        self.assertTrue(router.probe_due("old"))
        self.assertFalse(router.probe_due("old"))
        router.probe_finished("old")
        self.assertTrue(router.probe_due("old"))
