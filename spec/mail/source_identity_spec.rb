# encoding: utf-8
# frozen_string_literal: true
require 'spec_helper'

RSpec.describe Mail::SourceIdentity do
  let(:imap_fields) do
    {
      :protocol => :imap,
      :server => 'imap.example.test',
      :port => 993,
      :account => 'alice@example.test',
      :mailbox => 'INBOX',
      :uidvalidity => 42,
      :uid => 7
    }
  end

  let(:pop3_fields) do
    {
      :protocol => :pop3,
      :server => 'pop3.example.test',
      :port => 995,
      :account => 'alice@example.test',
      :uidl => 'receipt-001'
    }
  end

  describe "construction" do
    it "is immutable" do
      identity = described_class.new(imap_fields)
      expect(identity).to be_frozen
    end

    it "normalizes string keys and symbols" do
      identity = described_class.new(imap_fields.transform_keys(&:to_s))

      expect(identity.protocol).to eq(:imap)
      expect(identity.uid).to eq(7)
    end

    it "copies another identity" do
      original = described_class.new(imap_fields)
      copy = described_class.new(original)

      expect(copy).to eq(original)
      expect(copy.locator).to eq(original.locator)
    end

    it "rejects unknown fields rather than silently dropping evidence" do
      expect {
        described_class.new(imap_fields.merge(:uidvalidty => 99))
      }.to raise_error(ArgumentError, /uidvalidty/)
    end
  end

  describe "IMAP receipts" do
    it "is persistent when UIDVALIDITY, UID, mailbox and account are present" do
      identity = described_class.new(imap_fields)

      expect(identity).to be_persistent
      expect(identity.durability).to eq(described_class::PERSISTENT)
      expect(identity.missing_fields).to be_empty
    end

    it "does not merge receipts from a different UIDVALIDITY" do
      other = described_class.new(imap_fields.merge(:uidvalidity => 43))

      expect(described_class.new(imap_fields)).not_to eq(other)
    end

    it "does not merge receipts from a different mailbox" do
      other = described_class.new(imap_fields.merge(:mailbox => 'Archive'))

      expect(described_class.new(imap_fields)).not_to eq(other)
    end

    it "keeps receipts without UIDVALIDITY as incomplete evidence" do
      identity = described_class.new(imap_fields.reject { |key, _| key == :uidvalidity })

      expect(identity).not_to be_persistent
      expect(identity).to be_incomplete
      expect(identity.missing_fields).to include(:uidvalidity)
      expect(described_class.new(imap_fields)).not_to eq(identity)
    end

    it "locates the mailbox entry without relying on Message-ID" do
      identity = described_class.new(imap_fields)

      expect(identity.locator).to eq('imap://imap.example.test:993/INBOX?ACCOUNT=alice%40example.test&UIDVALIDITY=42&UID=7')
    end
  end

  describe "POP3 receipts" do
    it "is persistent only when a UIDL is available" do
      identity = described_class.new(pop3_fields)

      expect(identity).to be_persistent
      expect(identity.uidl).to eq('receipt-001')
    end

    it "treats a message number alone as session-scoped evidence" do
      fields = pop3_fields.reject { |key, _| key == :uidl }
      identity = described_class.new(fields.merge(:message_number => 3, :session_id => 'session-a'))

      expect(identity).not_to be_persistent
      expect(identity).to be_session_scoped
      expect(identity.durability).to eq(described_class::SESSION)
      expect(identity.locator).to include('MESSAGE=3')
      expect(identity.locator).to include('SESSION=session-a')
    end

    it "does not merge message numbers from separate sessions" do
      first = described_class.new(pop3_fields.reject { |key, _| key == :uidl }.merge(:message_number => 3, :session_id => 'session-a'))
      second = described_class.new(pop3_fields.reject { |key, _| key == :uidl }.merge(:message_number => 3, :session_id => 'session-b'))

      expect(first).not_to eq(second)
    end

    it "does not merge a UIDL with a bare message number" do
      strong = described_class.new(pop3_fields)
      weak = described_class.new(pop3_fields.reject { |key, _| key == :uidl }.merge(:message_number => 3, :session_id => 'session-a'))

      expect(strong).not_to eq(weak)
    end
  end

  describe "cross-protocol receipts" do
    it "does not equate IMAP and POP3 evidence even with matching text fields" do
      imap = described_class.new(imap_fields.merge(:uid => 'receipt-001'))
      pop3 = described_class.new(pop3_fields)

      expect(imap).not_to eq(pop3)
    end
  end

  describe ".aggregate" do
    def message(message_id, identity)
      Mail.new("Message-ID: <#{message_id}>\r\nSubject: notice\r\n\r\nbody").tap do |mail|
        mail.source_identity = identity
      end
    end

    it "keeps identical Message-IDs in separate groups when receipts differ" do
      first = message('dup@example.test', described_class.new(imap_fields.merge(:uid => 7)))
      second = message('dup@example.test', described_class.new(imap_fields.merge(:uid => 8)))

      expect(described_class.aggregate([first, second]).size).to eq(2)
      expect(described_class.duplicates([first, second])).to be_empty
    end

    it "groups messages only when their receipts are equivalent" do
      first = message('dup@example.test', described_class.new(imap_fields.merge(:uid => 7)))
      second = message('dup@example.test', described_class.new(imap_fields.merge(:uid => 7)))

      expect(described_class.aggregate([first, second]).size).to eq(1)
      expect(described_class.duplicates([first, second]).first.size).to eq(2)
    end

    it "keeps messages without receipts separate" do
      first = Mail.new("Message-ID: <dup@example.test>\r\n\r\nbody")
      second = Mail.new("Message-ID: <dup@example.test>\r\n\r\nbody")

      expect(described_class.aggregate([first, second]).size).to eq(2)
    end

    it "accepts identities directly as well as messages" do
      identity = described_class.new(imap_fields.merge(:uid => 7))
      copy = described_class.new(identity)

      expect(described_class.aggregate([identity, copy]).size).to eq(1)
    end
  end

  describe ".review" do
    it "prints a locator for each receipt and keeps the Message-ID visible" do
      messages = [
        Mail.new("Message-ID: <dup@example.test>\r\n\r\nbody").tap { |mail| mail.source_identity = described_class.new(imap_fields.merge(:uid => 7)) },
        Mail.new("Message-ID: <dup@example.test>\r\n\r\nbody").tap { |mail| mail.source_identity = described_class.new(imap_fields.merge(:uid => 8)) }
      ]

      output = described_class.review(messages)

      expect(output).to include('Message-ID: dup@example.test')
      expect(output).to include('receipt_groups=2')
      expect(output).to include('UID=7')
      expect(output).to include('UID=8')
    end
  end
end
