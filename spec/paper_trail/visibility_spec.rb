# frozen_string_literal: true

require "spec_helper"
require "paper_trail/visibility"

module PaperTrail
  ::RSpec.describe Visibility, :versioning do
    before do
      described_class.reset!
      described_class.define(:partner, restricted: %i[a_text])
    end

    after { described_class.reset! }

    describe ".define" do
      it "registers an immutable policy" do
        policy = described_class.define(:reader, restricted: %i[a_text], visible: nil)
        expect(policy).to be_frozen
        expect(described_class.policy(:reader)).to eq(policy)
      end

      it "rejects unknown policy names" do
        expect { described_class.policy(:missing) }.to raise_error(InvalidOption)
      end

      it "returns the internal policy for :internal and nil" do
        expect(described_class.policy(:internal)).to be(Visibility::InternalPolicy)
        expect(described_class.policy(nil)).to be(Visibility::InternalPolicy)
      end
    end

    describe "navigation" do
      it "keeps the policy on previous and next versions" do
        widget = Widget.create!(name: "Henry", a_text: "restricted old")
        widget.update!(name: "Harry")
        widget.update!(name: "Hugo")

        klass = Widget.paper_trail.version_class
        version = klass.where_object_changes(name: "Harry", visibility: :partner).first
        expect(version.previous.changeset.keys).not_to include("a_text")
        expect(version.next.changeset.keys).not_to include("a_text")
      end
    end

    describe "output projection" do
      it "removes restricted attributes from object, object_changes and changeset" do
        Widget.create!(name: "Henry", a_text: "restricted old").tap do |widget|
          widget.update!(name: "Harry")
        end

        version = Widget.paper_trail.version_class.
          where_object_changes(name: "Harry", visibility: :partner).first

        expect(version.changeset).to eq("name" => %w[Henry Harry])
        expect(version.object.fetch("a_text", nil)).to be_nil
        expect(version.attributes["object"]).not_to include("a_text")
        expect(version.read_attribute(:object)).not_to include("a_text")
        expect(version[:object]).not_to include("a_text")
        expect(version.inspect).not_to include("a_text")
        expect(version.as_json["object"]).not_to include("a_text")
      end

      it "leaves internal reads unchanged and keeps the raw column" do
        widget = Widget.create!(name: "Henry", a_text: "restricted old")

        internal = Widget.paper_trail.version_class.where_object(name: "Henry").first
        expect(internal.changeset).to include("a_text" => [nil, "restricted old"])
        expect(internal[:object]).to include("restricted old")
      end

      it "projects pluck results" do
        widget = Widget.create!(name: "Henry", a_text: "restricted old")

        plucked = Widget.paper_trail.version_class.
          where_object(name: "Henry", visibility: :partner).
          pluck(:object_changes)

        expect(plucked).to eq([{ "id" => [nil, widget.id], "name" => [nil, "Henry"] }])
      end
    end

    describe "query predicates" do
      it "cannot use a restricted value, from, to or existence predicate" do
        Widget.create!(name: "Henry", a_text: "restricted old")
        klass = Widget.paper_trail.version_class
        value = { a_text: "restricted old" }

        expect(klass.where_object(value, visibility: :partner).count).to eq(0)
        expect(klass.where_object_changes(value, visibility: :partner).count).to eq(0)
        expect(klass.where_object_changes_from(value, visibility: :partner).count).to eq(0)
        expect(klass.where_object_changes_to(value, visibility: :partner).count).to eq(0)
        expect(klass.where_attribute_changes(:a_text, visibility: :partner).count).to eq(0)
        expect(klass.where_attribute_changes(:a_text).count).to eq(1)
      end

      it "still allows public predicates" do
        widget = Widget.create!(name: "Henry")
        klass = Widget.paper_trail.version_class

        expect(klass.where_object_changes(name: "Henry", visibility: :partner).count).to eq(1)
      end

      it "permits explicitly authorized values for from/to and value predicates" do
        described_class.define(
          :archivist,
          restricted: %i[a_text],
          authorized_values: { a_text: ["restricted old"] }
        )
        widget = Widget.create!(name: "Henry", a_text: "restricted old")
        widget.update!(name: "Harry")
        klass = Widget.paper_trail.version_class

        value = { a_text: "restricted old" }
        expect(klass.where_object_changes_from(value, visibility: :archivist).count).to eq(1)
        expect(klass.where_object_changes(value, visibility: :archivist).count).to eq(1)
        expect(klass.where_object_changes_to(value, visibility: :archivist).count).to eq(0)
        expect(klass.where_attribute_changes(:a_text, visibility: :archivist).count).to eq(0)
      end

      it "supports an explicit field allowlist" do
        described_class.define(:only_name, visible: %w[name])
        widget = Widget.create!(name: "Henry", a_text: "restricted old")
        klass = Widget.paper_trail.version_class

        expect(klass.where_attribute_changes(:name, visibility: :only_name).count).to eq(1)
        expect(klass.where_attribute_changes(:a_text, visibility: :only_name).count).to eq(0)
      end

      it "rejects unknown visibility option keys" do
        expect {
          Widget.paper_trail.version_class.
            where_object({ name: "Henry" }, { visibilty: :partner })
        }.to raise_error(InvalidOption)
      end
    end
  end
end
