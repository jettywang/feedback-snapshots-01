import unittest

from patrol_agent.protocol import Segment, encode_report, encode_segment, parse_segment
from patrol_agent.reassembly import (
    BufferBudget,
    BufferLimit,
    ReportAssembler,
    ReportDeduplicator,
)


class SegmentProtocolTests(unittest.TestCase):
    def test_round_trip(self):
        frame = encode_segment("r1", 0, "hello", final=False)
        segment = parse_segment(frame)
        self.assertEqual(segment, Segment("r1", 0, "hello", False))

    def test_default_data_and_final(self):
        segment = parse_segment('{"id": "r1", "seq": 0}')
        self.assertEqual(segment.data, "")
        self.assertFalse(segment.final)

    def test_bytes_frame(self):
        frame = encode_segment("r1", 0, "ok", final=True).encode()
        segment = parse_segment(frame)
        self.assertEqual(segment.report_id, "r1")
        self.assertTrue(segment.final)

    def test_encode_report_splits_and_marks_final(self):
        frames = encode_report("r1", "abcdef", 2)
        self.assertEqual(len(frames), 3)
        segments = [parse_segment(frame) for frame in frames]
        self.assertEqual([segment.seq for segment in segments], [0, 1, 2])
        self.assertEqual([segment.final for segment in segments], [False, False, True])
        self.assertEqual("".join(segment.data for segment in segments), "abcdef")

    def test_encode_report_empty_payload(self):
        frames = encode_report("r1", "", 4)
        self.assertEqual(len(frames), 1)
        self.assertTrue(parse_segment(frames[0]).final)

    def test_invalid_fragment_size(self):
        with self.assertRaises(ValueError):
            encode_report("r1", "abc", 0)

    def test_invalid_json(self):
        with self.assertRaisesRegex(ValueError, "JSON"):
            parse_segment("not json")

    def test_invalid_utf8(self):
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            parse_segment(b"\xff")

    def test_not_an_object(self):
        with self.assertRaisesRegex(ValueError, "object"):
            parse_segment("[]")

    def test_bad_id(self):
        with self.assertRaisesRegex(ValueError, "'id'"):
            parse_segment('{"id": "", "seq": 0}')

    def test_bad_seq(self):
        with self.assertRaisesRegex(ValueError, "'seq'"):
            parse_segment('{"id": "r1", "seq": -1}')

    def test_bool_seq_rejected(self):
        with self.assertRaisesRegex(ValueError, "'seq'"):
            parse_segment('{"id": "r1", "seq": true}')

    def test_bad_data(self):
        with self.assertRaisesRegex(ValueError, "'data'"):
            parse_segment('{"id": "r1", "seq": 0, "data": 1}')

    def test_bad_final(self):
        with self.assertRaisesRegex(ValueError, "'final'"):
            parse_segment('{"id": "r1", "seq": 0, "final": "yes"}')


class BufferBudgetTests(unittest.TestCase):
    def test_reserve_and_release(self):
        budget = BufferBudget(10)
        budget.reserve(4)
        self.assertEqual(budget.used, 4)
        self.assertEqual(budget.remaining, 6)
        budget.release(4)
        self.assertEqual(budget.used, 0)

    def test_exhaustion(self):
        budget = BufferBudget(5)
        with self.assertRaises(BufferLimit):
            budget.reserve(6)

    def test_release_never_negative(self):
        budget = BufferBudget(5)
        budget.release(5)
        self.assertEqual(budget.used, 0)

    def test_invalid_limits(self):
        with self.assertRaises(ValueError):
            BufferBudget(0)
        budget = BufferBudget(5)
        with self.assertRaises(ValueError):
            budget.reserve(-1)
        with self.assertRaises(ValueError):
            budget.release(-1)


class ReportAssemblerTests(unittest.TestCase):
    def setUp(self):
        self.budget = BufferBudget(1024)
        self.assembler = ReportAssembler("old", self.budget)

    def test_single_frame_report(self):
        report = self.assembler.accept(Segment("r1", 0, "done", True))
        self.assertEqual(report, "done")
        self.assertEqual(self.assembler.in_flight, ())
        self.assertEqual(self.budget.used, 0)

    def test_multi_frame_report(self):
        self.assertIsNone(self.assembler.accept(Segment("r1", 0, "ab", False)))
        self.assertEqual(self.assembler.in_flight, ("r1",))
        self.assertEqual(self.assembler.buffered_size(), 2)
        report = self.assembler.accept(Segment("r1", 1, "cd", True))
        self.assertEqual(report, "abcd")
        self.assertEqual(self.budget.used, 0)

    def test_segment_without_opening_rejected(self):
        with self.assertRaisesRegex(ValueError, "opening segment"):
            self.assembler.accept(Segment("r1", 1, "x", False))

    def test_out_of_order_segment_rejected(self):
        self.assembler.accept(Segment("r1", 0, "a", False))
        with self.assertRaisesRegex(ValueError, "out-of-order"):
            self.assembler.accept(Segment("r1", 2, "c", False))

    def test_reports_are_isolated(self):
        self.assembler.accept(Segment("r1", 0, "a", False))
        self.assembler.accept(Segment("r2", 0, "b", False))
        self.assembler.accept(Segment("r1", 1, "a2", True))
        self.assembler.accept(Segment("r2", 1, "b2", True))
        self.assertEqual(self.assembler.in_flight, ())

    def test_two_connections_never_share_state(self):
        old = ReportAssembler("old", self.budget)
        new = ReportAssembler("new", self.budget)
        old.accept(Segment("r1", 0, "old-", False))
        with self.assertRaises(ValueError):
            new.accept(Segment("r1", 1, "-new", True))
        report = old.accept(Segment("r1", 1, "-old", True))
        self.assertEqual(report, "old--old")

    def test_drop_releases_buffer(self):
        self.assembler.accept(Segment("r1", 0, "abc", False))
        self.assertEqual(self.budget.used, 3)
        self.assembler.drop("r1")
        self.assertEqual(self.budget.used, 0)
        self.assembler.drop("r1")

    def test_reset_clears_every_in_flight_report(self):
        self.assembler.accept(Segment("r1", 0, "a", False))
        self.assembler.accept(Segment("r2", 0, "b", False))
        self.assembler.reset()
        self.assertEqual(self.assembler.in_flight, ())
        self.assertEqual(self.budget.used, 0)

    def test_budget_blocks_oversized_report(self):
        budget = BufferBudget(3)
        assembler = ReportAssembler("old", budget)
        assembler.accept(Segment("r1", 0, "ab", False))
        with self.assertRaises(BufferLimit):
            assembler.accept(Segment("r1", 1, "xx", False))


class ReportDeduplicatorTests(unittest.TestCase):
    def setUp(self):
        self.budget = BufferBudget(1024)
        self.deduplicator = ReportDeduplicator(self.budget)

    def test_first_seen_then_duplicate(self):
        self.assertTrue(self.deduplicator.remember("r1"))
        self.assertFalse(self.deduplicator.remember("r1"))
        self.assertIn("r1", self.deduplicator)
        self.assertEqual(len(self.deduplicator), 1)

    def test_lru_eviction_on_entry_cap(self):
        deduplicator = ReportDeduplicator(self.budget, max_entries=2)
        deduplicator.remember("r1")
        deduplicator.remember("r2")
        deduplicator.remember("r1")
        deduplicator.remember("r3")
        self.assertNotIn("r2", deduplicator)
        self.assertIn("r1", deduplicator)
        self.assertIn("r3", deduplicator)

    def test_budget_eviction_frees_space(self):
        budget = BufferBudget(6)
        deduplicator = ReportDeduplicator(budget)
        deduplicator.remember("aa")
        deduplicator.remember("bb")
        deduplicator.remember("ccc")
        self.assertNotIn("aa", deduplicator)
        self.assertLessEqual(budget.used, 6)

    def test_clear_releases_budget(self):
        self.deduplicator.remember("r1")
        self.deduplicator.clear()
        self.assertEqual(len(self.deduplicator), 0)
        self.assertEqual(self.budget.used, 0)


if __name__ == "__main__":
    unittest.main()
