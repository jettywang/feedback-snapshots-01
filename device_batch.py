"""Read batches of grouped device readings saved with bitstring.

A batch saves device data in groups. Every group declares its own dtype - byte
order, bit width and sign, for example 'intbe16' or 'intle8' - plus a byte
alignment, and is saved as its values followed by zero padding up to a whole
number of alignment bytes. The batch is the groups concatenated in order, and a
manifest records each group's spec together with the number of bits that were
actually saved for it.

The manifest is what keeps a bad save from desynchronising everything after it.
If one group was saved short - for example its trailing padding went missing -
a reader that just trusts the declared lengths starts the next group early and
decodes it with the wrong byte order, flipping signs as it goes. Here the
corrupt group is reported with exactly its missing bit range and no values are
published for it, while the groups around it are still decoded from their own
declarations. Parsing the concatenated stream in one pass (parse_batch) and
parsing the saved segments one at a time (parse_segments) give identical
results.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import bitstring
from bitstring import Bits, BitArray, Reader
from bitstring.dtypes import Dtype

__all__ = [
    "GroupSpec",
    "GroupRecord",
    "GroupSummary",
    "GroupResult",
    "CorruptGroup",
    "BatchResult",
    "encode_group",
    "encode_batch",
    "parse_batch",
    "parse_segments",
]


@dataclass(frozen=True)
class GroupSpec:
    """The declared layout of one group of readings.

    name -- Identifies the group in results.
    dtype -- The value interpretation, e.g. 'intbe16'. Declares the byte order,
             bit width and sign that the group is decoded with.
    count -- The number of values in the group.
    align -- The byte alignment the saved group is padded to.

    """

    name: str
    dtype: str
    count: int
    align: int = 1

    def __post_init__(self) -> None:
        dtype = Dtype(self.dtype)
        if dtype.bitlength is None or dtype.bitlength == 0:
            raise ValueError(f"Group '{self.name}' needs a dtype with a fixed, non-zero "
                             f"length, but '{self.dtype}' doesn't have one.")
        if self.count <= 0:
            raise ValueError(f"Group '{self.name}' must declare at least one value, "
                             f"not {self.count}.")
        if self.align <= 0:
            raise ValueError(f"Group '{self.name}' must declare a positive byte "
                             f"alignment, not {self.align}.")
        # Derived once: dtype parsing is too costly to repeat per group on a read.
        value_bits = dtype.bitlength * self.count
        object.__setattr__(self, "_parsed_dtype", dtype)
        object.__setattr__(self, "_value_bits", value_bits)
        object.__setattr__(self, "_pad_bits", (-value_bits) % (self.align * 8))

    @property
    def value_bits(self) -> int:
        """The bits taken by the declared values, before any padding."""
        return self._value_bits

    @property
    def pad_bits(self) -> int:
        """The trailing padding bits needed to reach the declared alignment."""
        return self._pad_bits

    @property
    def declared_bits(self) -> int:
        """The bits a complete save of the group occupies, padding included."""
        return self._value_bits + self._pad_bits


@dataclass(frozen=True)
class GroupRecord:
    """A manifest entry: a group's spec and how many bits were actually saved.

    saved_bits is None for a healthy save, meaning the full declared length.
    A shorter value marks a corrupt save, with the missing bit range given by
    missing_bits.

    """

    spec: GroupSpec
    saved_bits: int | None = None

    def __post_init__(self) -> None:
        if self.saved_bits is not None and not 0 <= self.saved_bits <= self.spec.declared_bits:
            raise ValueError(f"Group '{self.spec.name}' declares {self.spec.declared_bits} "
                             f"bits, so {self.saved_bits} saved bits makes no sense.")

    @property
    def actual_bits(self) -> int:
        """The bits the group occupies in the saved data."""
        return self.spec.declared_bits if self.saved_bits is None else self.saved_bits

    @property
    def missing_bits(self) -> int:
        """The bit range the save is missing: zero for a healthy group."""
        return self.spec.declared_bits - self.actual_bits


@dataclass(frozen=True)
class GroupSummary:
    """A group's byte order declaration and a digest of its values."""

    name: str
    dtype: str
    count: int
    minimum: int | float
    maximum: int | float


@dataclass(eq=False)
class GroupResult:
    """A completely decoded group. The values stay packed in an Array."""

    spec: GroupSpec
    array: bitstring.Array

    def __eq__(self, other: object) -> bool:
        return (isinstance(other, GroupResult) and self.spec == other.spec
                and self.array.data == other.array.data)

    @property
    def values(self) -> list:
        """The decoded values as a plain list."""
        return self.array.tolist()

    @property
    def summary(self) -> GroupSummary:
        """The group's dtype declaration plus count, minimum and maximum."""
        values = self.array.tolist()
        return GroupSummary(self.spec.name, self.spec.dtype, len(values),
                            min(values), max(values))


@dataclass(frozen=True)
class CorruptGroup:
    """A group whose save is incomplete.

    Only the missing bit range is reported; no values are published for it,
    not even a readable prefix.
    """

    spec: GroupSpec
    missing_bits: int


@dataclass
class BatchResult:
    """The outcome of parsing a batch, in group order."""

    groups: list[GroupResult | CorruptGroup]

    @property
    def complete(self) -> list[GroupResult]:
        """The groups that decoded completely."""
        return [g for g in self.groups if isinstance(g, GroupResult)]

    @property
    def corrupt(self) -> list[CorruptGroup]:
        """The groups reported as corrupt, with their missing bit ranges."""
        return [g for g in self.groups if isinstance(g, CorruptGroup)]

    def _group(self, name: str) -> GroupResult:
        for group in self.groups:
            if group.spec.name == name:
                if isinstance(group, CorruptGroup):
                    raise KeyError(f"Group '{name}' is corrupt: its final "
                                   f"{group.missing_bits} bits were never saved.")
                return group
        raise KeyError(f"No group named '{name}'.")

    def values(self, name: str) -> list:
        """The decoded values of a complete group."""
        return self._group(name).values

    def summary(self, name: str) -> GroupSummary:
        """The dtype declaration and digest of a complete group."""
        return self._group(name).summary


def encode_group(spec: GroupSpec, values: Sequence) -> BitArray:
    """Save one group: its values followed by zero padding to its alignment."""
    if len(values) != spec.count:
        raise ValueError(f"Group '{spec.name}' declares {spec.count} values, "
                         f"but {len(values)} were given.")
    data = BitArray(bitstring.Array(spec.dtype, values).data)
    if spec.pad_bits:
        data += Bits.from_zeros(spec.pad_bits)
    return data


def encode_batch(groups: Sequence[tuple[GroupSpec, Sequence]]) -> tuple[BitArray, list[GroupRecord]]:
    """Save a whole batch, returning the concatenated stream and its manifest."""
    stream = BitArray()
    records = []
    for spec, values in groups:
        stream += encode_group(spec, values)
        records.append(GroupRecord(spec))
    return stream, records


def _parse_group(reader: Reader, record: GroupRecord, available: int) -> GroupResult | CorruptGroup:
    spec = record.spec
    if available < spec.declared_bits:
        return CorruptGroup(spec, spec.declared_bits - available)
    array = reader.read_array(spec._parsed_dtype, spec.count)
    if spec.pad_bits:
        reader.pos += spec.pad_bits
    return GroupResult(spec, array)


def parse_batch(source: Bits, records: Sequence[GroupRecord]) -> BatchResult:
    """Parse a concatenated batch stream in one pass, following the manifest.

    Each group starts where the manifest says the previous one ended, so a
    group that was saved short neither shifts nor recolours the groups after
    it. A group whose full declared bits aren't there becomes a CorruptGroup
    carrying its actual missing bit range, and the parse moves on.
    """
    reader = Reader(source)
    length = len(source)
    groups = []
    append = groups.append
    # The loop is inlined and works off cached attributes: with many small
    # groups the per-group Python overhead would otherwise dominate the read.
    for record in records:
        spec = record.spec
        declared = spec._value_bits + spec._pad_bits
        saved = record.saved_bits
        if saved is None:
            saved = declared
        pos = reader.pos
        available = length - pos
        if saved < available:
            available = saved
        if available < declared:
            append(CorruptGroup(spec, declared - available))
            reader.pos = pos + available
            continue
        array = reader.read_array(spec._parsed_dtype, spec.count)
        pad = spec._pad_bits
        if pad:
            reader.pos = reader.pos + pad
        append(GroupResult(spec, array))
    return BatchResult(groups)


def parse_segments(segments: Sequence[Bits], records: Sequence[GroupRecord]) -> BatchResult:
    """Parse a batch given as one saved segment per group.

    This is the split-read counterpart of parse_batch() and returns the same
    results for the same manifest: every group is decoded with its own declared
    byte order, and a short segment is reported as corrupt with its actual
    missing bit range.
    """
    if len(segments) != len(records):
        raise ValueError(f"Got {len(segments)} segments for {len(records)} manifest records.")
    groups = []
    for segment, record in zip(segments, records):
        available = min(record.actual_bits, len(segment))
        groups.append(_parse_group(Reader(segment), record, available))
    return BatchResult(groups)
