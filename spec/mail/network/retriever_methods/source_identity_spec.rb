# encoding: utf-8
# frozen_string_literal: true
require 'spec_helper'

RSpec.describe "Retriever source identity" do
  let(:duplicate_source) do
    "Message-ID: <background-notice@example.test>\r\n" \
    "From: notices@example.test\r\n" \
    "To: operator@example.test\r\n" \
    "Subject: Background notice\r\n" \
    "Date: Tue, 01 Dec 2026 00:00:00 +0000\r\n" \
    "\r\n" \
    "The same declared Message-ID was used twice.\r\n"
  end

  # Minimal IMAP session.  Each instance is one retrieval session, so the tests
  # can simulate two mailbox views without touching shared global state.
  class FakeIMAPSession
    def initialize(messages, uidvalidity)
      @messages = messages
      @uidvalidity = uidvalidity
    end

    def login(*); end
    def disconnected?; true; end
    def disconnect; end

    def select(mailbox)
      @mailbox = mailbox
    end

    def examine(mailbox)
      select(mailbox)
    end

    def responses(type = nil)
      return @responses if type.nil?
      type.to_s.upcase == 'UIDVALIDITY' ? [@uidvalidity] : []
    end

    def uid_search(keys, charset = nil)
      @messages.map { |uid, _| uid }
    end

    def uid_fetch(uid, attributes)
      raw = @messages.assoc(uid).last
      [Struct.new(:attr).new({ 'RFC822' => raw, 'FLAGS' => [] })]
    end

    def uid_store(*); end
    def expunge; end
  end

  describe "IMAP" do
    before do
      Mail.defaults do
        retriever_method :imap, :address => 'imap.example.test',
                                :port => 993,
                                :user_name => 'operator@example.test',
                                :password => nil,
                                :enable_ssl => true
      end
    end

    after do
      MockIMAP.reset_uidvalidity!
    end

    it "records the Mailbox, UIDVALIDITY and UID separately from the Message-ID header" do
      session = FakeIMAPSession.new([[42, duplicate_source]], 900)
      allow(Net::IMAP).to receive(:new).and_return(session)

      message = Mail.first
      identity = message.source_identity

      expect(message.message_id).to eq('background-notice@example.test')
      expect(identity.protocol).to eq(:imap)
      expect(identity.server).to eq('imap.example.test')
      expect(identity.account).to eq('operator@example.test')
      expect(identity.mailbox).to eq('INBOX')
      expect(identity.uidvalidity).to eq(900)
      expect(identity.uid).to eq(42)
      expect(identity).to be_persistent
      expect(identity.locator).to include('UIDVALIDITY=900')
      expect(identity.locator).to include('UID=42')
    end

    it "keeps two retrieval sessions with different UIDs in separate receipt groups" do
      first_session = FakeIMAPSession.new([[11, duplicate_source]], 900)
      second_session = FakeIMAPSession.new([[12, duplicate_source]], 900)
      allow(Net::IMAP).to receive(:new).and_return(first_session, second_session)

      first = Mail.first
      second = Mail.first

      expect(first.message_id).to eq(second.message_id)
      expect(first.source_identity).not_to eq(second.source_identity)
      expect(Mail::SourceIdentity.aggregate([first, second]).size).to eq(2)
      expect(Mail::SourceIdentity.duplicates([first, second])).to be_empty

      report = Mail::SourceIdentity.review([first, second])
      expect(report).to include('Message-ID: background-notice@example.test')
      expect(report).to include('receipt_groups=2')
      expect(report).to include('UID=11')
      expect(report).to include('UID=12')
    end

    it "does not merge two sessions after the mailbox generation changes" do
      before_rebuild = FakeIMAPSession.new([[11, duplicate_source]], 900)
      after_rebuild = FakeIMAPSession.new([[11, duplicate_source]], 901)
      allow(Net::IMAP).to receive(:new).and_return(before_rebuild, after_rebuild)

      first = Mail.first
      second = Mail.first

      expect(first.source_identity.uid).to eq(second.source_identity.uid)
      expect(first.source_identity).not_to eq(second.source_identity)
      expect(first.source_identity.locator).to include('UIDVALIDITY=900')
      expect(second.source_identity.locator).to include('UIDVALIDITY=901')
    end

    it "does not include receipt data in the encoded header" do
      session = FakeIMAPSession.new([[42, duplicate_source]], 900)
      allow(Net::IMAP).to receive(:new).and_return(session)

      message = Mail.first

      expect(message.source_identity).not_to be_nil
      expect(message.encoded).not_to include('UIDVALIDITY')
      expect(message.encoded).not_to include('X-Mail-Receipt')
      expect(message.header['X-Mail-Receipt']).to be_nil
    end
  end

  describe "POP3" do
    before do
      MockPOP3.uidls = (0..19).map { |index| "uidl-#{index}" }
      Mail.defaults do
        retriever_method :pop3, :address => 'pop3.example.test',
                                :port => 995,
                                :user_name => 'operator@example.test',
                                :password => nil,
                                :enable_ssl => true
      end
    end

    after do
      MockPOP3.uidls = nil
    end

    it "records the UIDL and message number separately from the Message-ID header" do
      message = Mail.first
      identity = message.source_identity

      expect(identity.protocol).to eq(:pop3)
      expect(identity.server).to eq('pop3.example.test')
      expect(identity.account).to eq('operator@example.test')
      expect(identity.uidl).to eq('uidl-0')
      expect(identity.message_number).to eq(0)
      expect(identity).to be_persistent
    end

    it "treats a POP3 message number alone as weak, session-scoped evidence" do
      MockPOP3.uidls = nil

      message = Mail.first
      identity = message.source_identity

      expect(identity).not_to be_persistent
      expect(identity.durability).to eq(Mail::SourceIdentity::SESSION)
      expect(identity.missing_fields).to include(:uidl)
      expect(identity.locator).to include('MESSAGE=0')
      expect(identity.locator).to include('SESSION=')
    end

    it "keeps two sessions with only message numbers separate" do
      MockPOP3.uidls = nil

      first = Mail.first
      second = Mail.first

      expect(first.source_identity.message_number).to eq(second.source_identity.message_number)
      expect(first.source_identity).not_to eq(second.source_identity)
      expect(Mail::SourceIdentity.aggregate([first, second]).size).to eq(2)
    end
  end

  describe "control message" do
    it "leaves an ordinary message without a receipt unchanged" do
      message = Mail.new(duplicate_source)

      expect(message.message_id).to eq('background-notice@example.test')
      expect(message.source_identity).to be_nil
      expect(message.receipt_locator).to be_nil
      expect(Mail::SourceIdentity.aggregate([message]).size).to eq(1)
      expect(Mail::SourceIdentity.duplicates([message])).to be_empty
      expect(message.encoded).to include('Message-ID: <background-notice@example.test>')
    end

    it "keeps a single retrieved message as the same Message object contract" do
      Mail.defaults do
        retriever_method :test
      end
      Mail::TestRetriever.emails = [Mail.new(duplicate_source)]

      message = Mail.first

      expect(message).to be_a(Mail::Message)
      expect(message.message_id).to eq('background-notice@example.test')
    end
  end

  describe "two in-memory retrieval sessions" do
    it "keeps duplicate declarations distinguishable and reviewable" do
      first = Mail.new(duplicate_source)
      first.source_identity = Mail::SourceIdentity.new(
        :protocol => :imap,
        :server => 'imap.example.test',
        :account => 'operator@example.test',
        :mailbox => 'INBOX',
        :uidvalidity => 900,
        :uid => 12,
        :session_id => 'session-one'
      )

      second = Mail.new(duplicate_source)
      second.source_identity = Mail::SourceIdentity.new(
        :protocol => :pop3,
        :server => 'pop3.example.test',
        :account => 'operator@example.test',
        :uidl => 'uidl-900-12',
        :message_number => 12,
        :session_id => 'session-two'
      )

      expect(first.message_id).to eq(second.message_id)
      expect(first.source_identity).not_to eq(second.source_identity)

      report = Mail::SourceIdentity.review([first, second])
      expect(report.lines.grep(/receipt_groups=2/)).not_to be_empty
      expect(report).to include('imap://imap.example.test/INBOX?ACCOUNT=operator%40example.test&UIDVALIDITY=900&UID=12&SESSION=session-one')
      expect(report).to include('pop3://pop3.example.test/?ACCOUNT=operator%40example.test&UIDL=uidl-900-12&MESSAGE=12&SESSION=session-two')
    end
  end
end
