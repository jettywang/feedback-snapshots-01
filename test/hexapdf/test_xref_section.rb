# -*- encoding: utf-8 -*-

require 'test_helper'
require 'hexapdf/xref_section'

describe HexaPDF::XRefSection::Entry do
  it "can describe itself" do
    free = HexaPDF::XRefSection::Entry.new(:free, 1, 2)
    normal = HexaPDF::XRefSection::Entry.new(:in_use, 1, 2, 10)
    compressed = HexaPDF::XRefSection::Entry.new(:compressed, 1, 0, 2, 10)
    assert_match(/1,2 type=free/, free.to_s)
    assert_match(/1,2 type=normal/, normal.to_s)
    assert_match(/1,0 type=compressed/, compressed.to_s)
  end

  it "supports unknown entries" do
    entry = HexaPDF::XRefSection.unknown_entry(7)
    assert(entry.unknown?)
    refute(entry.verified?)
    assert_match(/type=unknown/, entry.to_s)
  end

  it "treats all other entry types as verified" do
    assert(HexaPDF::XRefSection.in_use_entry(1, 0, 1).verified?)
    assert(HexaPDF::XRefSection.free_entry(1, 0).verified?)
    assert(HexaPDF::XRefSection.compressed_entry(1, 2, 0).verified?)
  end
end

describe HexaPDF::XRefSection do
  before do
    @xref_section = HexaPDF::XRefSection.new
  end

  describe "merge" do
    it "adds all entries from the other xref section, potentially overwriting entries" do
      @xref_section.add_in_use_entry(1, 0, 1)
      xref = HexaPDF::XRefSection.new
      xref.add_in_use_entry(1, 0, 2)
      xref.add_in_use_entry(2, 0, 2)
      assert_equal(1, @xref_section[1, 0].pos)
      assert_nil(@xref_section[2, 0])

      @xref_section.merge!(xref)
      assert_equal(2, @xref_section[1, 0].pos)
      assert_equal(2, @xref_section[2, 0].pos)
    end

    it "marks an entry as overridden when an object number is replaced" do
      @xref_section.add_in_use_entry(1, 0, 1)
      xref = HexaPDF::XRefSection.new
      xref.add_in_use_entry(1, 0, 2)
      refute(@xref_section.entry_overridden?(@xref_section[1, 0]))
      @xref_section.merge!(xref)
      assert(@xref_section.entry_overridden?(@xref_section[1, 0]))
      assert_equal(2, @xref_section[1, 0].pos)
    end
  end

  describe "merge_complementary!" do
    before do
      @table = HexaPDF::XRefSection.new
      @table.default_source = :table
      @table.default_revision = 0
      @table.add_in_use_entry(1, 0, 10)
      @table.add_in_use_entry(2, 0, 20)
      @stream = HexaPDF::XRefSection.new
      @stream.default_source = :stream
      @stream.default_revision = 0
    end

    it "keeps entries that are only present in one index (complementary)" do
      @stream.add_in_use_entry(3, 0, 30)
      @table.merge_complementary!(@stream)
      assert_equal(10, @table[1, 0].pos)
      assert_equal(20, @table[2, 0].pos)
      assert_equal(30, @table[3, 0].pos)
      assert_equal(:stream, @table.entry_source(@table[3, 0]))
    end

    it "lets the stream entry override the table entry for the same object number" do
      @stream.add_in_use_entry(2, 0, 99)
      @table.merge_complementary!(@stream)
      entry = @table[2, 0]
      assert_equal(99, entry.pos)
      assert_equal(:stream, @table.entry_source(entry))
      assert(@table.entry_overridden?(entry))
    end

    it "lets a compressed stream entry override an in-use table entry" do
      @stream.add_compressed_entry(2, 8, 0)
      @table.merge_complementary!(@stream)
      entry = @table[2, 0]
      assert(entry.compressed?)
      assert_equal(8, entry.objstm)
      assert(@table.entry_overridden?(entry))
    end

    it "records unknown stream entries without replacing verified table entries" do
      @stream.add_unknown_entry(2, source: :stream, revision: 0, range: [2, 4])
      @stream.add_unknown_entry(5, source: :stream, revision: 0, range: [2, 4])
      @table.merge_complementary!(@stream)

      # The verified table entry still wins for object resolution.
      assert_equal(20, @table[2, 0].pos)
      assert(@table[2, 0].verified?)
      # But the unresolved range stays discoverable with its provenance.
      assert(@table.unknown_entry?(2))
      assert(@table.unknown_entry?(5))
      unknown = @table.unknown_entry(5)
      assert(unknown.unknown?)
      refute(unknown.verified?)
      assert_equal([2, 4], @table.entry_range(unknown))
      assert_equal(0, @table.entry_revision(unknown))
      assert_equal([2, 5], @table.each_unknown_entry.map {|oid, _entry| oid }.sort)
    end
  end

  describe "unknown entries" do
    it "stores unknown entries separately and never returns them via the verified lookup" do
      @xref_section.add_in_use_entry(1, 0, 10)
      @xref_section.add_unknown_entry(1, source: :stream, revision: 0, range: [1, 1])
      @xref_section.add_unknown_entry(2, source: :stream, revision: 0, range: [1, 2])
      assert_nil(@xref_section[2, 0])
      assert(@xref_section.unknown_entry?(2))
      refute(@xref_section.unknown_entry?(3))
      assert_equal([1, 2], @xref_section.each_unknown_entry.map {|oid, _entry| oid }.sort)
    end

    it "removes the unknown entry together with the verified one" do
      @xref_section.add_in_use_entry(1, 0, 10)
      @xref_section.add_unknown_entry(1, source: :stream, revision: 0)
      @xref_section.delete(1)
      refute(@xref_section.entry?(1))
      refute(@xref_section.unknown_entry?(1))
    end

    it "takes unknown object numbers into account for max_oid" do
      @xref_section.add_in_use_entry(1, 0, 10)
      @xref_section.add_unknown_entry(9, source: :stream, revision: 0)
      assert_equal(9, @xref_section.max_oid)
    end
  end

  describe "each_subsection" do
    def assert_subsections(result)
      assert_equal(result, @xref_section.each_subsection.map {|s| s.map(&:oid) })
    end

    it "works for newly initialized objects" do
      assert_subsections([[]])
    end

    it "works for a single subsection" do
      @xref_section.add_in_use_entry(1, 0, 0)
      @xref_section.add_in_use_entry(2, 0, 0)
      assert_subsections([[1, 2]])
    end

    it "works for multiple subsections" do
      @xref_section.add_in_use_entry(10, 0, 0)
      @xref_section.add_in_use_entry(11, 0, 0)
      @xref_section.add_in_use_entry(1, 0, 0)
      @xref_section.add_in_use_entry(2, 0, 0)
      @xref_section.add_in_use_entry(20, 0, 0)
      assert_subsections([[1, 2], [10, 11], [20]])
    end

    it "yields a single subsection if the section was marked as the initial one" do
      @xref_section.mark_as_initial_section!
      @xref_section.add_in_use_entry(6, 0, 0)
      @xref_section.add_in_use_entry(7, 0, 0)
      @xref_section.add_in_use_entry(9, 0, 0)
      @xref_section.add_in_use_entry(1, 0, 0)
      @xref_section.add_in_use_entry(2, 0, 0)
      result = @xref_section.each_subsection.map {|s| s.map {|e| [e.oid, e.type] }}
      assert_equal([[[0, :free], [1, :in_use], [2, :in_use],
                     [3, :free], [4, :free], [5, :free],
                     [6, :in_use], [7, :in_use],
                     [8, :free],
                     [9, :in_use]]], result)
    end
  end
end
