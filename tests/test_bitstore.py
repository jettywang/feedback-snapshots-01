#!/usr/bin/env python

import pytest
import sys
sys.path.insert(0, '..')
import bitstring
from tibs import Mutibs
import sys
MutableBitStore = bitstring.bitstore.MutableBitStore

sys.path.insert(0, '..')


class TestBasicFunctionality:

    def test_getting_int(self):
        a = MutableBitStore(Mutibs.from_bin('001'))
        assert a.getindex(0) == 0
        assert a.getindex(1) == 0
        assert a.getindex(2) == 1

        assert a.getindex(-1) == 1
        assert a.getindex(-2) == 0
        assert a.getindex(-3) == 0

        with pytest.raises(IndexError):
            _ = a.getindex(3)
        with pytest.raises(IndexError):
            _ = a.getindex(-4)


import hashlib
from bitstring import Bits, BitArray
from bitstring.bitstore import ConstBitStore, _windowed_byte_arguments


class TestSharedCarrierFragmentViews:
    # One large backing carrier split into read-only memory-view fragments, with
    # a short middle fragment. Coordinates are always relative to the view the
    # caller passed, and a window must never reach outside that view.

    SEGMENTS = 5
    SEG_BYTES = 64 * 1024

    @pytest.fixture()
    def carrier(self):
        size = self.SEGMENTS * self.SEG_BYTES
        data = bytearray((i * 7 + (i >> 8) + ((i >> 16) * 3)) & 0xff for i in range(size))
        for seg in range(self.SEGMENTS):
            start = seg * self.SEG_BYTES
            data[start:start + 8] = f"SEG{seg:02d}!!!".encode("ascii")
        return data

    @staticmethod
    def digest(bits: Bits) -> bytes:
        return hashlib.sha256(bits.to_bytes()).digest()

    def test_readonly_view_and_independent_copy_agree(self, carrier):
        view = memoryview(carrier).toreadonly()
        for seg in range(self.SEGMENTS):
            start = seg * self.SEG_BYTES
            fragment = view[start:start + self.SEG_BYTES]
            independent = Bits(bytes(carrier[start:start + self.SEG_BYTES]))
            assert Bits(fragment) == independent
            assert Bits.from_bytes(fragment) == independent
            # The same fragment addressed by carrier-absolute coordinates through
            # the one shared carrier view.
            assert Bits.from_bytes(view, offset=start * 8,
                                   length=self.SEG_BYTES * 8) == independent
            # A sub-byte window inside the fragment keeps the fragment's own base.
            assert Bits.from_bytes(fragment, offset=13, length=512) == \
                Bits.from_bytes(bytes(fragment), offset=13, length=512)
            store = ConstBitStore.from_buffer(fragment, 13, 512)
            assert Bits.from_tibs(store.to_tibs()) == \
                Bits.from_bytes(bytes(fragment), offset=13, length=512)

    def test_short_middle_fragment_fails_and_neighbours_stay_stable(self, carrier):
        view = memoryview(carrier).toreadonly()
        bad_seg = 2
        bad_start = bad_seg * self.SEG_BYTES
        delivered = self.SEG_BYTES - 4096
        declared = self.SEG_BYTES + 4096
        expected = {
            seg: hashlib.sha256(
                bytes(carrier[seg * self.SEG_BYTES:(seg + 1) * self.SEG_BYTES])).digest()
            for seg in range(self.SEGMENTS) if seg != bad_seg
        }
        bad_view = view[bad_start:bad_start + delivered]
        failing_entries = (
            lambda: Bits.from_bytes(bad_view, offset=0, length=declared * 8),
            lambda: BitArray.from_bytes(bad_view, offset=0, length=declared * 8),
            lambda: Bits.from_tibs(
                ConstBitStore.from_buffer(bad_view, 0, declared * 8).to_tibs()),
        )
        for entry in failing_entries:
            with pytest.raises(ValueError) as excinfo:
                entry()
            # The diagnostic bounds are relative to the short view; the field tool
            # maps that position back to the carrier via the fragment's base offset.
            assert str(delivered * 8) in str(excinfo.value)

        # Alternate adjacent healthy fragments around the failed middle segment.
        order = (3, 1, 4, 0, 3, 4, 1, 0)
        for _ in range(3):
            for seg in order:
                start = seg * self.SEG_BYTES
                frag_view = view[start:start + self.SEG_BYTES]
                via_view = self.digest(Bits(frag_view))
                via_coords = self.digest(
                    Bits.from_bytes(view, offset=start * 8, length=self.SEG_BYTES * 8))
                via_copy = hashlib.sha256(
                    bytes(carrier[start:start + self.SEG_BYTES])).digest()
                assert via_view == via_coords == via_copy == expected[seg]

    @pytest.mark.parametrize("factory", [Bits.from_bytes, BitArray.from_bytes])
    def test_ranges_outside_a_fragment_are_rejected(self, factory):
        fragment = memoryview(b"\x00" * 32)
        with pytest.raises(ValueError):
            factory(fragment, offset=32 * 8, length=8)
        with pytest.raises(ValueError):
            factory(fragment, offset=0, length=32 * 8 + 1)
        with pytest.raises(ValueError):
            factory(fragment, offset=-1)

    def test_window_passes_only_covering_bytes_to_the_core(self, carrier):
        view = memoryview(carrier)
        offset = 2 * self.SEG_BYTES * 8 + 5
        length = 1024 * 8
        window, bit_offset, bit_length = _windowed_byte_arguments(view, offset, length)
        assert window.nbytes <= (length + 7) // 8 + 1
        assert window.nbytes < view.nbytes
        assert (bit_offset, bit_length) == (5, length)
        raw = bytes(view)
        byte_start = offset // 8
        byte_end = (offset + length + 7) // 8
        assert bytes(window) == raw[byte_start:byte_end]
        # Re-applying the residual coordinates to the trimmed window decodes the
        # same bits as addressing the original carrier directly.
        got = Bits.from_bytes(window, offset=bit_offset, length=bit_length)
        want = Bits.from_bytes(raw, offset=offset, length=length)
        assert got == want

    @pytest.mark.parametrize("cls", [Bits, BitArray])
    def test_non_contiguous_view_still_reads_correctly(self, cls):
        # A strided view can't be trimmed to covering bytes, so the core gets it
        # as it is - the coordinates must still be relative to the view itself.
        carrier = bytes(range(256))
        strided = memoryview(carrier)[10:100:2]
        assert cls.from_bytes(strided, offset=8, length=16) == \
            Bits.from_bytes(bytes(strided), offset=8, length=16)
        assert cls.from_bytes(strided) == Bits(bytes(strided))
