import unittest

from ncclient.compliance import (
    ABSENT,
    DEVICE_DEFAULT,
    EXPLICIT,
    NEEDS_EVIDENCE,
    NO_CHANGE,
    PROPOSE_CHANGE,
    UNKNOWN,
    BaselineRule,
    CompliancePreview,
    Snapshot,
    build_read_plan,
    choose_change_datastore,
    preview_baseline,
)


class _Reply:
    def __init__(self, data_ele):
        self.data_ele = data_ele


def _cap(name, params=""):
    uri = "urn:ietf:params:netconf:capability:%s:1.0" % name
    return uri + ("?" + params if params else "")


TAGGED_CAPS = [
    _cap("with-defaults", "basic-mode=explicit&also-supported=report-all-tagged"),
    _cap("candidate"),
]

PAIRED_CAPS = [
    _cap("with-defaults", "basic-mode=explicit&also-supported=report-all"),
    _cap("writable-running"),
]

OPAQUE_CAPS = [_cap("with-defaults", "basic-mode=explicit")]


def _data(body, defaults_ns=False):
    ns = 'xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"'
    extra = (
        ' xmlns:wd="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults"'
        if defaults_ns else ""
    )
    return "<data %s%s>%s</data>" % (ns, extra, body)


TAGGED_SNAPSHOT = Snapshot(
    "running",
    _data(
        '<system><ssh><enabled wd:default="true">true</enabled>'
        '<max-sessions wd:default="true">4</max-sessions></ssh></system>',
        defaults_ns=True,
    ),
    "report-all-tagged",
)


class TestSnapshotInput(unittest.TestCase):

    def test_from_reply_uses_existing_data_element(self):
        from ncclient.xml_ import to_ele

        reply = _Reply(to_ele(_data(
            "<system><ssh><enabled>true</enabled></ssh></system>"
        )))
        snapshot = Snapshot.from_reply(
            reply, datastore="running", with_defaults="explicit"
        )
        preview = preview_baseline(
            [BaselineRule("system/ssh/enabled", "true")],
            OPAQUE_CAPS,
            [snapshot],
        )
        result = preview.results[0]
        self.assertEqual(result.classification, EXPLICIT)
        self.assertEqual(result.decision, NO_CHANGE)

    def test_from_reply_rejects_missing_data(self):
        with self.assertRaises(ValueError):
            Snapshot.from_reply(_Reply(None), datastore="running")

    def test_unknown_read_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            Snapshot("running", "<data/>", with_defaults="report-all-taggedish")


class TestReadPlan(unittest.TestCase):

    def test_tagged_device_uses_one_read(self):
        plan = build_read_plan(TAGGED_CAPS)
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0].with_defaults, "report-all-tagged")
        self.assertTrue(plan[0].distinguishes_defaults)
        self.assertIn("report-all-tagged", plan[0].reason)

    def test_paired_device_uses_explicit_then_report_all(self):
        plan = build_read_plan(PAIRED_CAPS)
        self.assertEqual(
            [step.with_defaults for step in plan],
            ["explicit", "report-all"],
        )
        self.assertTrue(all(step.distinguishes_defaults for step in plan))

    def test_opaque_device_does_not_claim_defaults_are_separated(self):
        plan = build_read_plan(OPAQUE_CAPS)
        self.assertEqual(plan[0].with_defaults, "explicit")
        self.assertFalse(plan[0].distinguishes_defaults)
        self.assertIn("not evidence", plan[0].reason)

    def test_device_without_capability_has_no_validated_mode(self):
        plan = build_read_plan([])
        self.assertIsNone(plan[0].with_defaults)
        self.assertFalse(plan[0].distinguishes_defaults)


class TestCapabilityAwareReads(unittest.TestCase):

    def test_tagged_device_separates_device_default_from_explicit(self):
        rules = [
            BaselineRule("system/ssh/enabled", "true"),
            BaselineRule("system/ssh/max-sessions", "2"),
        ]
        preview = preview_baseline(rules, TAGGED_CAPS, [TAGGED_SNAPSHOT])

        enabled, sessions = preview.results
        self.assertEqual(enabled.classification, DEVICE_DEFAULT)
        self.assertEqual(enabled.decision, NO_CHANGE)
        self.assertIsNone(enabled.proposal)
        self.assertIn("no explicit override", enabled.note)

        self.assertEqual(sessions.classification, DEVICE_DEFAULT)
        self.assertEqual(sessions.decision, PROPOSE_CHANGE)
        self.assertEqual(sessions.datastore, "candidate")
        self.assertIn("device default", sessions.note)
        self.assertEqual(sessions.proposal.target, "candidate")
        self.assertEqual(sessions.proposal.path, "system/ssh/max-sessions")
        self.assertEqual(sessions.proposal.desired, "2")

    def test_explicit_value_is_not_mistaken_for_default(self):
        snapshot = Snapshot(
            "running",
            _data(
                '<system><ssh><max-sessions wd:default="false">8</max-sessions>'
                "</ssh></system>",
                defaults_ns=True,
            ),
            "report-all-tagged",
        )
        preview = preview_baseline(
            [BaselineRule("system/ssh/max-sessions", "10")],
            TAGGED_CAPS,
            [snapshot],
        )
        result = preview.results[0]
        self.assertEqual(result.classification, EXPLICIT)
        self.assertEqual(result.decision, PROPOSE_CHANGE)
        self.assertEqual(result.datastore, "candidate")

    def test_paired_device_subtracts_explicit_from_report_all(self):
        explicit = Snapshot(
            "running",
            _data("<system><ssh><max-sessions>8</max-sessions></ssh></system>"),
            "explicit",
        )
        report_all = Snapshot(
            "running",
            _data(
                "<system><ssh><enabled>true</enabled>"
                "<max-sessions>8</max-sessions></ssh></system>"
            ),
            "report-all",
        )
        rules = [
            BaselineRule("system/ssh/enabled", "true"),
            BaselineRule("system/ssh/max-sessions", "2"),
        ]
        preview = preview_baseline(rules, PAIRED_CAPS, [explicit, report_all])

        enabled, sessions = preview.results
        self.assertEqual(enabled.classification, DEVICE_DEFAULT)
        self.assertEqual(enabled.decision, NO_CHANGE)
        self.assertIn("report-all minus explicit", enabled.evidence[-1])

        self.assertEqual(sessions.classification, EXPLICIT)
        self.assertEqual(sessions.decision, PROPOSE_CHANGE)
        self.assertEqual(sessions.datastore, "running")

    def test_report_all_without_explicit_is_not_treated_as_default(self):
        report_all = Snapshot(
            "running",
            _data("<system><ssh><enabled>true</enabled></ssh></system>"),
            "report-all",
        )
        preview = preview_baseline(
            [BaselineRule("system/ssh/enabled", "true")],
            PAIRED_CAPS,
            [report_all],
        )
        result = preview.results[0]
        self.assertEqual(result.classification, UNKNOWN)
        self.assertEqual(result.decision, NO_CHANGE)
        self.assertIn("cannot prove", result.note)
        self.assertIn("missing_reads", preview.to_dict())

    def test_explicit_only_device_never_claims_a_secure_default(self):
        explicit = Snapshot(
            "running",
            _data("<system><ssh/></system>"),
            "explicit",
        )
        preview = preview_baseline(
            [BaselineRule("system/ssh/enabled", "true")],
            OPAQUE_CAPS,
            [explicit],
        )
        result = preview.results[0]
        self.assertEqual(result.classification, UNKNOWN)
        self.assertEqual(result.decision, NEEDS_EVIDENCE)
        self.assertIsNone(result.proposal)
        self.assertIn("does not prove", result.note)


class TestInsufficientEvidence(unittest.TestCase):

    def test_no_snapshot_needs_evidence(self):
        preview = preview_baseline(
            [BaselineRule("system/ssh/enabled", "true")],
            TAGGED_CAPS,
        )
        result = preview.results[0]
        self.assertEqual(result.decision, NEEDS_EVIDENCE)
        self.assertEqual(result.classification, UNKNOWN)
        self.assertIn("No snapshot", result.note)
        self.assertEqual(
            [step.with_defaults for step in preview.missing_reads],
            ["report-all-tagged"],
        )

    def test_absent_secure_setting_after_defaults_read_is_proposed(self):
        snapshot = Snapshot(
            "running",
            _data("<system><ssh/></system>"),
            "report-all-tagged",
        )
        preview = preview_baseline(
            [
                BaselineRule(
                    "system/ssh/enabled",
                    "true",
                    on_absent="noncompliant",
                )
            ],
            TAGGED_CAPS,
            [snapshot],
        )
        result = preview.results[0]
        self.assertEqual(result.classification, ABSENT)
        self.assertEqual(result.decision, PROPOSE_CHANGE)
        self.assertEqual(result.datastore, "candidate")

    def test_absent_with_unknown_policy_needs_evidence(self):
        snapshot = Snapshot(
            "running",
            _data("<system><ssh/></system>"),
            "report-all-tagged",
        )
        preview = preview_baseline(
            [BaselineRule("system/ssh/enabled", "true")],
            TAGGED_CAPS,
            [snapshot],
        )
        result = preview.results[0]
        self.assertEqual(result.decision, NEEDS_EVIDENCE)
        self.assertIn("confirm whether absence is acceptable", result.note)

    def test_absent_from_explicit_read_is_not_proof(self):
        snapshot = Snapshot(
            "running",
            _data("<system><ssh/></system>"),
            "explicit",
        )
        preview = preview_baseline(
            [BaselineRule("system/ssh/enabled", "true")],
            OPAQUE_CAPS,
            [snapshot],
        )
        result = preview.results[0]
        self.assertEqual(result.classification, UNKNOWN)
        self.assertEqual(result.decision, NEEDS_EVIDENCE)


class TestChangePlan(unittest.TestCase):

    def test_candidate_preferred_for_repair(self):
        datastore, reason = choose_change_datastore(TAGGED_CAPS)
        self.assertEqual(datastore, "candidate")
        self.assertIn("stage and validate", reason)

    def test_writable_running_when_no_candidate(self):
        caps = [
            _cap("with-defaults", "basic-mode=explicit&also-supported=report-all-tagged"),
            _cap("writable-running"),
        ]
        datastore, reason = choose_change_datastore(caps)
        self.assertEqual(datastore, "running")
        self.assertIn("directly to running", reason)

    def test_changing_requires_evidence_when_no_writable_datastore(self):
        preview = preview_baseline(
            [BaselineRule("system/ssh/enabled", "true")],
            OPAQUE_CAPS,
            [
                Snapshot(
                    "running",
                    _data("<system><ssh><enabled>false</enabled></ssh></system>"),
                    "explicit",
                )
            ],
        )
        result = preview.results[0]
        self.assertEqual(result.decision, NEEDS_EVIDENCE)
        self.assertIn("no writable datastore", result.note)
        self.assertIsNone(result.proposal)
        self.assertIsNone(preview.change_datastore)

    def test_explicit_change_datastore_overrides_capability_order(self):
        datastore, reason = choose_change_datastore(
            TAGGED_CAPS, requested="startup"
        )
        self.assertEqual(datastore, "startup")
        self.assertIn("Caller selected", reason)

    def test_summary_counts_all_three_outcomes(self):
        preview = preview_baseline(
            [
                BaselineRule("system/ssh/max-sessions", "2"),
                BaselineRule("system/ssh/enabled", "true"),
                BaselineRule("system/ntp/enabled", "true"),
            ],
            TAGGED_CAPS,
            [TAGGED_SNAPSHOT],
        )
        self.assertEqual(
            preview.summary,
            {NO_CHANGE: 1, PROPOSE_CHANGE: 1, NEEDS_EVIDENCE: 1},
        )

        payload = preview.to_dict()
        self.assertEqual(payload["summary"], preview.summary)
        self.assertEqual(payload["change_datastore"], "candidate")
        self.assertEqual(len(payload["results"]), 3)
