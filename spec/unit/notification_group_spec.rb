# -*- coding: utf-8 -*-
# frozen_string_literal: true
require "spec_helper"

require "tmpdir"

describe Bunny::NotificationGroup::Assembler do
  def properties_for(business_id:, group_id:, sequence:, size:, index:)
    Bunny::MessageProperties.new(
      headers: {
        Bunny::NotificationGroup::GROUP_ID_HEADER    => group_id,
        Bunny::NotificationGroup::SEQUENCE_HEADER    => sequence,
        Bunny::NotificationGroup::SIZE_HEADER        => size,
        Bunny::NotificationGroup::INDEX_HEADER       => index,
        Bunny::NotificationGroup::BUSINESS_ID_HEADER => business_id
      }
    )
  end

  def deliver(assembler, business_id:, group_id:, sequence:, size:, index:, payload: business_id)
    assembler.handle(nil, properties_for(
      business_id: business_id, group_id: group_id,
      sequence: sequence, size: size, index: index
    ), payload)
  end

  subject { described_class.new }

  it "does not hand over a group before its tail arrives" do
    outcome, missing = deliver(subject, business_id: "b1", group_id: "g1", sequence: 1, size: 2, index: 0)

    expect(outcome).to eq :incomplete
    expect(missing).to eq [1]
    expect(subject.pending_group_count).to eq 1
  end

  it "hands over the whole group in index order" do
    deliver(subject, business_id: "b2", group_id: "g1", sequence: 1, size: 3, index: 1)
    outcome, missing = deliver(subject, business_id: "b1", group_id: "g1", sequence: 1, size: 3, index: 0)
    expect(outcome).to eq :incomplete
    expect(missing).to eq [2]

    outcome, items = deliver(subject, business_id: "b3", group_id: "g1", sequence: 1, size: 3, index: 2)

    expect(outcome).to eq :complete
    expect(items.map(&:first)).to eq %w[b1 b2 b3]
    expect(subject.pending_group_count).to eq 0
  end

  it "keeps groups in publication order when a later group is complete first" do
    deliver(subject, business_id: "c1", group_id: "g2", sequence: 2, size: 1, index: 0)
    expect(subject.pending_sequences).to eq [2]

    outcome, _ = deliver(subject, business_id: "b1", group_id: "g1", sequence: 1, size: 2, index: 0)
    expect(outcome).to eq :incomplete

    outcome, items = deliver(subject, business_id: "b2", group_id: "g1", sequence: 1, size: 2, index: 1)

    expect(outcome).to eq :complete
    expect(items.map(&:first)).to eq %w[b1 b2 c1]
    expect(subject.pending_group_count).to eq 0
  end

  it "drops a redelivered item instead of showing it twice" do
    deliver(subject, business_id: "b1", group_id: "g1", sequence: 1, size: 2, index: 0)
    deliver(subject, business_id: "b2", group_id: "g1", sequence: 1, size: 2, index: 1)

    outcome, items = deliver(subject, business_id: "b1", group_id: "g1", sequence: 1, size: 2, index: 0)

    expect(outcome).to eq :duplicate
    expect(items).to eq []
  end

  it "raises once too many groups wait for a missing item" do
    bounded = described_class.new(max_pending_groups: 1)
    deliver(bounded, business_id: "x1", group_id: "gx", sequence: 1, size: 2, index: 0)

    expect do
      deliver(bounded, business_id: "y1", group_id: "gy", sequence: 2, size: 2, index: 0)
    end.to raise_error(described_class::TooManyPendingGroups)
  end

  it "hands an ordinary message back as not part of a group" do
    outcome, items = subject.handle(nil, Bunny::MessageProperties.new(headers: {}), "hello")

    expect(outcome).to eq :not_a_group_item
    expect(items).to eq []
  end

  it "keeps already visible items across a reload when given a file store" do
    Dir.mktmpdir do |dir|
      path = File.join(dir, "seen.log")

      first = described_class.new(seen_store: described_class::FileSeenStore.new(path))
      deliver(first, business_id: "r1", group_id: "g1", sequence: 1, size: 2, index: 0)
      outcome, items = deliver(first, business_id: "r2", group_id: "g1", sequence: 1, size: 2, index: 1)
      expect(outcome).to eq :complete

      reloaded = described_class.new(seen_store: described_class::FileSeenStore.new(path))
      outcome, items = deliver(reloaded, business_id: "r1", group_id: "g1", sequence: 1, size: 2, index: 0)

      expect(outcome).to eq :duplicate
      expect(items).to eq []
    end
  end
end
