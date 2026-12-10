#!/usr/bin/env ruby

require File.expand_path(File.join(File.dirname(__FILE__), "test_helper"))

# Regression coverage for feedback UID 78124 (question B022): a child's
# lazy read parameter must resolve against its own parent's valid state in
# both early derived-parameter lookup and full traversal, and a half-finished
# Struct read must not surface fabricated values while the failure is always
# attributed to the record that is actually incomplete.

class Feedback78124ParentMock
  def parent_value
    "parent"
  end

  def has_parameter?(_key)
    false
  end

  def safe_respond_to?(symbol, include_private = false)
    respond_to?(symbol, include_private)
  end
end

class Feedback78124ChildMock
  attr_accessor :parent

  def initialize(parent)
    @parent = parent
  end

  def has_parameter?(_key)
    false
  end

  def get_parameter(_key)
    nil
  end

  def safe_respond_to?(symbol, include_private = false)
    respond_to?(symbol, include_private)
  end
end

class LazyParentMeterTag < BinData::Record
  endian :little

  uint8  :name_len
  string :name, read_length: :name_len
  uint8  :metric_len
  string :metric, read_length: :metric_len
end

class LazyParentMeterArchive < BinData::Record
  endian :little

  array :tags, type: :lazy_parent_meter_tag, initial_length: 2
end

module Feedback78124Helpers
  def meter_tag(name, metric)
    [name.bytesize].pack("C") + name.b + [metric.bytesize].pack("C") + metric.b
  end

  def healthy_stream
    meter_tag("meter", "HELLO") + meter_tag("meter", "WORLD")
  end

  # The second same-named tag declares five metric bytes but stores three.
  def truncated_second_stream
    meter_tag("meter", "HELLO") +
      [5].pack("C") + "meter".b + [5].pack("C") + "WOR".b
  end

  def expected_healthy_snapshot
    {
      tags: [
        { name_len: 5, name: "meter", metric_len: 5, metric: "HELLO" },
        { name_len: 5, name: "meter", metric_len: 5, metric: "WORLD" }
      ]
    }
  end
end

describe BinData::LazyEvaluator, "override scoping" do
  it "restores overrides after the evaluation that used them" do
    evaluator = BinData::LazyEvaluator.new(
      Feedback78124ChildMock.new(Feedback78124ParentMock.new)
    )

    _(evaluator.lazy_eval(lambda { parent_value }, parent_value: "override"))
      .must_equal "override"
    _(evaluator.lazy_eval(lambda { parent_value })).must_equal "parent"
  end
end

describe BinData::Base, "prototype cloning" do
  it "rebinds a memoized lazy evaluator to the clone" do
    source = LazyParentMeterTag.new
    source.lazy_evaluator

    clone = source.new
    evaluator = clone.lazy_evaluator

    _(evaluator.instance_variable_get(:@obj).equal?(clone)).must_equal true
    _(evaluator.instance_variable_get(:@obj).equal?(source)).must_equal false
  end
end

describe "BinData archive with two same-named parent tags" do
  include Feedback78124Helpers

  it "keeps early derived parameters bound to each own parent" do
    preview = LazyParentMeterArchive.new
    preview.tags[0].metric_len = 5
    preview.tags[1].metric_len = 7

    lengths = preview.tags.map do |tag|
      tag.metric.eval_parameter(:read_length).to_i
    end

    _(lengths).must_equal [5, 7]
  end

  it "produces identical healthy summaries from full traversal" do
    archive = LazyParentMeterArchive.read(healthy_stream)
    _(archive.snapshot).must_equal expected_healthy_snapshot
  end

  it "locates truncation at the actually missing second tag child" do
    archive = LazyParentMeterArchive.new
    error = assert_raises(IOError) { archive.read(truncated_second_stream) }

    _(error.message).must_match(/\Adata truncated for obj\.tags\[1\]\.metric\z/)
  end

  it "keeps the completed first sibling readable after the later failure" do
    archive = LazyParentMeterArchive.new
    assert_raises(IOError) { archive.read(truncated_second_stream) }

    _(archive.tags[0].snapshot).must_equal(
      { name_len: 5, name: "meter", metric_len: 5, metric: "HELLO" }
    )
  end

  it "replays the same boundary error from every access entry and order" do
    archive = LazyParentMeterArchive.new
    read_error = assert_raises(IOError) { archive.read(truncated_second_stream) }

    orders = [
      %i[archive_snapshot second_snapshot second_derived],
      %i[second_derived second_snapshot archive_snapshot]
    ]

    orders.each do |order|
      order.each do |entry|
        message =
          case entry
          when :archive_snapshot
            assert_raises(IOError) { archive.snapshot }.message
          when :second_snapshot
            assert_raises(IOError) { archive.tags[1].snapshot }.message
          when :second_derived
            assert_raises(IOError) { archive.tags[1].metric.eval_parameter(:read_length) }.message
          end

        _(message).must_equal read_error.message
      end
    end
  end

  it "recovers with the correct summary when rereading healthy bytes" do
    archive = LazyParentMeterArchive.new
    assert_raises(IOError) { archive.read(truncated_second_stream) }

    _(archive.read(healthy_stream).snapshot).must_equal expected_healthy_snapshot
  end
end
