"""Tests for the grouped device-reading batch parser in device_batch.py."""

import gc
import resource
import time

import pytest

import bitstring
from bitstring import Bits

from device_batch import (
    BatchResult,
    CorruptGroup,
    GroupRecord,
    GroupResult,
    GroupSpec,
    encode_batch,
    encode_group,
    parse_batch,
    parse_segments,
)


def mixed_specs(count=3):
    """Groups mixing byte orders, widths and alignments."""
    return [
        GroupSpec("be16", "intbe16", count, align=2),
        GroupSpec("le16", "intle16", count, align=4),
        GroupSpec("be8", "intbe8", count, align=2),
        GroupSpec("le32", "intle32", count, align=4),
    ]


def group_values(spec, seed):
    lo = -(1 << (spec.value_bits // spec.count - 1))
    hi = (1 << (spec.value_bits // spec.count - 1)) - 1
    width = hi - lo + 1
    return [lo + (seed * 37 + i * 101) % width for i in range(spec.count)]


def healthy_batch():
    specs = mixed_specs()
    groups = [(spec, group_values(spec, i)) for i, spec in enumerate(specs)]
    stream, records = encode_batch(groups)
    return groups, stream, records


class TestHealthyBatch:
    def test_each_group_decodes_per_its_own_declaration(self):
        groups, stream, records = healthy_batch()
        result = parse_batch(stream, records)
        assert not result.corrupt
        for spec, values in groups:
            assert result.values(spec.name) == values

    def test_negative_values_keep_their_sign_in_both_byte_orders(self):
        spec_be = GroupSpec("be", "intbe16", 2, align=2)
        spec_le = GroupSpec("le", "intle16", 2, align=2)
        stream, records = encode_batch([(spec_be, [-1, -32768]),
                                        (spec_le, [-2, -32768])])
        result = parse_batch(stream, records)
        assert result.values("be") == [-1, -32768]
        assert result.values("le") == [-2, -32768]

    def test_alignment_padding_is_skipped_per_declaration(self):
        # 3 x 8 bits padded to 2-byte alignment leaves one pad byte per group.
        specs = [GroupSpec("a", "intbe8", 3, align=2), GroupSpec("b", "intle8", 3, align=2)]
        stream, records = encode_batch([(specs[0], [-1, 2, -3]), (specs[1], [4, -5, 6])])
        assert len(stream) == 64
        result = parse_batch(stream, records)
        assert result.values("a") == [-1, 2, -3]
        assert result.values("b") == [4, -5, 6]

    def test_summary_carries_the_declared_byte_order(self):
        groups, stream, records = healthy_batch()
        result = parse_batch(stream, records)
        for spec, values in groups:
            summary = result.summary(spec.name)
            assert summary.dtype == spec.dtype
            assert summary.count == len(values)
            assert summary.minimum == min(values)
            assert summary.maximum == max(values)


class TestCorruptGroup:
    def corrupt_middle_batch(self):
        """A middle group saved without its trailing padding."""
        specs = mixed_specs()
        groups = [(spec, group_values(spec, i)) for i, spec in enumerate(specs)]
        stream = bitstring.BitArray()
        records = []
        for i, (spec, values) in enumerate(groups):
            saved = encode_group(spec, values)
            if i == 1:
                saved = saved[:spec.value_bits]  # the trailing padding went missing
            stream += saved
            records.append(GroupRecord(spec, len(saved)))
        return groups, stream, records

    def test_corrupt_group_reports_exactly_the_missing_bits(self):
        groups, stream, records = self.corrupt_middle_batch()
        result = parse_batch(stream, records)
        assert len(result.corrupt) == 1
        corrupt = result.corrupt[0]
        assert corrupt.spec.name == "le16"
        assert corrupt.missing_bits == groups[1][0].pad_bits

    def test_corrupt_group_publishes_no_values(self):
        _, stream, records = self.corrupt_middle_batch()
        result = parse_batch(stream, records)
        assert "le16" not in [g.spec.name for g in result.complete]
        with pytest.raises(KeyError):
            result.values("le16")
        with pytest.raises(KeyError):
            result.summary("le16")

    def test_group_after_corrupt_keeps_its_own_byte_order(self):
        groups, stream, records = self.corrupt_middle_batch()
        result = parse_batch(stream, records)
        # The group after the corrupt one is complete and decodes as declared.
        following = groups[2]
        assert result.values(following[0].name) == following[1]
        assert result.summary(following[0].name).dtype == following[0].dtype

    def test_group_truncated_inside_its_values(self):
        spec = GroupSpec("g", "intle16", 4, align=2)
        saved = encode_group(spec, [1, -2, 3, -4])[:40]  # the save stopped mid-group
        stream, _ = encode_batch([(GroupSpec("ok", "intbe8", 2), [1, 2])])
        stream += saved
        records = [GroupRecord(GroupSpec("ok", "intbe8", 2)),
                   GroupRecord(spec, 40)]
        result = parse_batch(stream, records)
        assert result.corrupt == [CorruptGroup(spec, missing_bits=spec.declared_bits - 40)]

    def test_stream_truncated_at_the_final_group(self):
        groups, stream, records = healthy_batch()
        del stream[-12:]  # the last group never fully made it to disk
        result = parse_batch(stream, records)
        assert [g.spec.name for g in result.complete] == ["be16", "le16", "be8"]
        assert result.corrupt == [CorruptGroup(records[-1].spec, missing_bits=12)]


class TestSplitAndContinuousConsistency:
    def test_segments_and_stream_agree_on_a_healthy_batch(self):
        groups, stream, records = healthy_batch()
        segments = [encode_group(spec, values) for spec, values in groups]
        continuous = parse_batch(stream, records)
        split = parse_segments(segments, records)
        assert continuous.groups == split.groups

    def test_next_group_byte_order_and_summary_agree_after_corruption(self):
        specs = mixed_specs()
        groups = [(spec, group_values(spec, i)) for i, spec in enumerate(specs)]
        segments = []
        records = []
        for i, (spec, values) in enumerate(groups):
            saved = encode_group(spec, values)
            if i == 1:
                saved = saved[:spec.value_bits]
            segments.append(saved)
            records.append(GroupRecord(spec, len(saved)))
        stream = bitstring.BitArray()
        for segment in segments:
            stream += segment
        continuous = parse_batch(stream, records)
        split = parse_segments(segments, records)
        assert continuous.groups == split.groups
        # The group after the corrupt one: same byte order and summary either way.
        following = groups[2][0].name
        assert continuous.summary(following) == split.summary(following)
        assert continuous.summary(following).dtype == groups[2][0].dtype

    def test_segment_count_must_match_the_manifest(self):
        groups, stream, records = healthy_batch()
        with pytest.raises(ValueError):
            parse_segments([stream], records)


class TestDeclarations:
    def test_dtype_must_have_a_fixed_length(self):
        with pytest.raises(ValueError):
            GroupSpec("bad", "intbe", 2)

    def test_count_and_align_must_be_positive(self):
        with pytest.raises(ValueError):
            GroupSpec("bad", "intbe16", 0)
        with pytest.raises(ValueError):
            GroupSpec("bad", "intbe16", 2, align=0)

    def test_saved_bits_cannot_exceed_the_declaration(self):
        spec = GroupSpec("g", "intbe16", 2)
        with pytest.raises(ValueError):
            GroupRecord(spec, spec.declared_bits + 8)

    def test_encode_group_checks_the_value_count(self):
        with pytest.raises(ValueError):
            encode_group(GroupSpec("g", "intbe16", 2), [1])

    def test_encode_group_pads_to_the_declared_alignment(self):
        spec = GroupSpec("g", "intle16", 3, align=4)
        saved = encode_group(spec, [1, 2, 3])
        assert len(saved) == 64
        assert saved[-16:] == Bits.from_zeros(16)


class TestPerformance:
    def large_healthy_batch(self, groups=2000, count=500):
        specs = [GroupSpec(f"g{i}", "intbe16" if i % 2 == 0 else "intle16", count, align=2)
                 for i in range(groups)]
        data = [(spec, group_values(spec, i)) for i, spec in enumerate(specs)]
        return encode_batch(data)

    def test_mixed_batch_extra_rss_stays_under_10_mib(self):
        stream, records = self.large_healthy_batch()
        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        result = parse_batch(stream, records)
        # Touch every group so lazy work can't hide outside the measurement.
        total = sum(len(g.array) for g in result.complete)
        after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        assert total == 2000 * 500
        # ru_maxrss is bytes on macOS and KiB on Linux.
        extra = after - before
        if extra < 10 * 1024:  # looks like KiB units
            extra *= 1024
        assert extra < 10 * 1024 * 1024

    def test_healthy_continuous_read_keeps_ninety_percent_throughput(self):
        stream, records = self.large_healthy_batch(groups=4000)

        def raw_read():
            reader = bitstring.Reader(stream)
            for record in records:
                spec = record.spec
                reader.read_array(spec.dtype, spec.count)
                if spec.pad_bits:
                    reader.pos += spec.pad_bits

        def timed(fn, repeats=15):
            best = float("inf")
            for _ in range(repeats):
                start = time.perf_counter()
                fn()
                best = min(best, time.perf_counter() - start)
            return best

        gc.collect()
        gc.disable()
        try:
            baseline = timed(raw_read)
            parsed = timed(lambda: parse_batch(stream, records))
        finally:
            gc.enable()
        assert parsed <= baseline / 0.9
