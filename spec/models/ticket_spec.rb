# frozen_string_literal: true

require "spec_helper"

# Covers reification of versions whose `item_type` and inheritance column
# still reference legacy STI class names, using the application-declared
# `historical_type_map` on the version class (`TicketVersion`).
RSpec.describe Ticket, :versioning do
  it "is an STI base with two subclasses and a type-cast column" do
    expect(described_class.inheritance_column).to eq("type")
    expect(BillingTicket.ancestors).to include(described_class)
    expect(OpsTicket.ancestors).to include(described_class)
    ticket = BillingTicket.create!(subject: "s", properties: { "amount" => 1 })
    expect(ticket.reload.properties).to eq("amount" => 1)
  end

  it "keeps version classes without a declared map on the legacy code path" do
    expect(PaperTrail::Version.historical_type_map).to be_nil
    animal = Animal.create!(name: "Original")
    animal.update!(name: "Updated")
    reified = animal.versions.last.reify
    expect(reified).to be_an(Animal)
    expect(reified.name).to eq("Original")
  end

  describe "reify with a declared historical type map" do
    # Rewrite a version the way the table migration left it: `item_type`
    # and the stored inheritance column value reference legacy class names.
    def rewrite_version_as_legacy(version, item_type:, sti_type:)
      attrs = version.object_deserialized
      attrs["type"] = sti_type
      version.update_columns(
        item_type: item_type,
        object: PaperTrail.serializer.dump(attrs)
      )
      version.reload
    end

    # Capture the SQL issued while reifying, so the reconstruction path
    # can be asserted on.
    def capture_sql
      queries = []
      subscriber = ActiveSupport::Notifications.subscribe("sql.active_record") do |*, payload|
        queries << payload[:sql] unless payload[:name].to_s.match?(/SCHEMA|TRANSACTION/)
      end
      result = yield
      [result, queries]
    ensure
      ActiveSupport::Notifications.unsubscribe(subscriber)
    end

    def ticket_queries(queries)
      queries.select { |sql| sql.match?(/tickets/i) }
    end

    context "when the current row has changed type since the historical version" do
      it "rebuilds the historical identity without touching the current row" do
        ticket = BillingTicket.create!(subject: "Refund requested", properties: { "amount" => 100 })
        ticket.update!(subject: "Refund approved")
        version = rewrite_version_as_legacy(
          ticket.versions.last, item_type: "LegacyTicket", sti_type: "LegacyBillingTicket"
        )
        ticket.update_columns(subject: "Refund escalated to ops", type: "OpsTicket")

        current_before = Ticket.find(ticket.id).attributes
        version_before = version.attributes.deep_dup

        reified, queries = capture_sql { version.reify }

        # The reconstruction performs a single current-row lookup through
        # the mapped base class, and issues no writes.
        lookups = ticket_queries(queries)
        expect(lookups.size).to eq(1)
        expect(lookups.first).to match(/id/i)
        expect(queries.grep(/INSERT|UPDATE|DELETE/i)).to be_empty

        # The result carries the historical identity, not the current row's.
        expect(reified).to be_a(BillingTicket)
        expect(reified).to be_new_record
        expect(reified.id).to eq(ticket.id)
        expect(reified.type).to eq("BillingTicket")
        expect(reified.subject).to eq("Refund requested")
        expect(reified.properties).to eq("amount" => 100)
        expect(reified.version).to eq(version)

        # Neither the current row nor the version record changed.
        expect(Ticket.find(ticket.id)).to be_an(OpsTicket)
        expect(Ticket.find(ticket.id).attributes).to eq(current_before)
        expect(version.reload.attributes).to eq(version_before)
      end
    end

    context "when the item was deleted but the historical mapping is complete" do
      it "rebuilds a viewable historical record from the version alone" do
        ticket = OpsTicket.create!(subject: "Disk full", properties: { "host" => "web-1" })
        ticket.update!(subject: "Disk full on web-1")
        version = rewrite_version_as_legacy(
          ticket.versions.last, item_type: "LegacyOpsTicket", sti_type: "LegacyOpsTicket"
        )
        ticket_id = ticket.id
        ticket.delete

        version_before = version.attributes.deep_dup

        reified, queries = capture_sql { version.reify }

        lookups = ticket_queries(queries)
        expect(lookups.size).to eq(1)
        expect(queries.grep(/INSERT|UPDATE|DELETE/i)).to be_empty

        expect(reified).to be_an(OpsTicket)
        expect(reified).to be_new_record
        expect(reified.id).to eq(ticket_id)
        expect(reified.type).to eq("OpsTicket")
        expect(reified.subject).to eq("Disk full")
        expect(reified.properties).to eq("host" => "web-1")
        expect(reified.version).to eq(version)

        expect(Ticket.unscoped.where(id: ticket_id)).to be_empty
        expect(version.reload.attributes).to eq(version_before)
      end

      it "reifies a destroy version into the mapped historical class" do
        version = TicketVersion.create!(
          item_type: "LegacyBillingTicket",
          item_id: 123,
          event: "destroy",
          object: PaperTrail.serializer.dump(
            "id" => 123,
            "type" => "LegacyBillingTicket",
            "subject" => "Archived refund",
            "properties" => '{"amount":7}'
          ),
          created_at: 1.day.ago
        )

        reified = version.reify

        expect(reified).to be_a(BillingTicket)
        expect(reified).to be_new_record
        expect(reified.subject).to eq("Archived refund")
        expect(reified.properties).to eq("amount" => 7)
        expect(reified.type).to eq("BillingTicket")
      end
    end

    context "when the mapped base class and the stored inheritance column conflict" do
      it "returns viewable historical data without using the current row" do
        ticket = OpsTicket.create!(subject: "Now handled by ops", properties: { "host" => "web-9" })
        ticket.update!(subject: "Now handled by ops, v2")
        version = rewrite_version_as_legacy(
          ticket.versions.last, item_type: "LegacyOpsTicket", sti_type: "LegacyBillingTicket"
        )

        current_before = Ticket.find(ticket.id).attributes

        reified = version.reify

        # BillingTicket cannot be explained as an OpsTicket, so the
        # historical identity is unprovable: the base class is used and the
        # current row is not assigned onto.
        expect(reified).to be_an(OpsTicket)
        expect(reified).to be_new_record
        expect(reified.id).to eq(ticket.id)
        expect(reified.subject).to eq("Now handled by ops")
        expect(reified.properties).to eq("host" => "web-9")

        expect(Ticket.find(ticket.id).attributes).to eq(current_before)
      end
    end

    context "when the current row is consistent with the historical identity" do
      it "reifies onto the current row, as the legacy path does" do
        ticket = BillingTicket.create!(subject: "Refund requested", properties: { "amount" => 3 })
        ticket.update!(subject: "Refund approved")
        version = rewrite_version_as_legacy(
          ticket.versions.last, item_type: "LegacyTicket", sti_type: "LegacyBillingTicket"
        )

        reified, queries = capture_sql { version.reify }

        expect(ticket_queries(queries).size).to eq(1)
        expect(reified).to be_a(BillingTicket)
        expect(reified).to be_persisted
        expect(reified.id).to eq(ticket.id)
        expect(reified.subject).to eq("Refund requested")
        expect(reified.properties).to eq("amount" => 3)

        # The in-memory assignment is never persisted.
        expect(Ticket.find(ticket.id).subject).to eq("Refund approved")
      end
    end
  end
end
