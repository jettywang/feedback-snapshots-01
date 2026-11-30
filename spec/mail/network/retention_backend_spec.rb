# encoding: utf-8
# frozen_string_literal: true
require 'spec_helper'

# In-memory IMAP server for the retention rehearsal. Keeps mailboxes with a
# UIDVALIDITY generation, records every command in a call log, and can drop
# the connection before a delete confirmation receipt is sent.
class RetentionFakeServer
  Message = Struct.new(:uid, :flags, :rfc822)
  Mailbox = Struct.new(:uidvalidity, :messages)

  attr_reader :calls

  def initialize
    @mailboxes = {}
    @calls = []
    @drop_before_confirming_store_of = nil
  end

  def open_mailbox(name, uidvalidity, messages)
    @mailboxes[name] = Mailbox.new(uidvalidity, messages)
  end

  # The server reopens the same-named mailbox: new generation, UIDs may be
  # reused for unrelated mail.
  def reopen_mailbox(name, uidvalidity, messages)
    open_mailbox(name, uidvalidity, messages)
  end

  def mailbox(name)
    @mailboxes.fetch(name)
  end

  def log(*entry)
    @calls << entry
  end

  def calls_for(command)
    @calls.select { |entry| entry.first == command }
  end

  # The next UID STORE for +uid+ is applied server-side, but the connection
  # drops before the confirmation receipt reaches the client.
  def drop_connection_before_confirming_store_of(uid)
    @drop_before_confirming_store_of = uid
  end

  def drop_for_store?(uid)
    if @drop_before_confirming_store_of == uid
      @drop_before_confirming_store_of = nil
      true
    else
      false
    end
  end
end

# In-memory IMAP client speaking the Net::IMAP subset used by Mail::IMAP and
# Mail::RetentionBackend, backed by a RetentionFakeServer.
class RetentionFakeImap
  FetchData = Struct.new(:attr)

  attr_reader :responses

  def initialize(server)
    @server = server
    @connected = false
    @mailbox = nil
    @responses = {}
  end

  def login(user, _password)
    @server.log(:login, user)
    @connected = true
    true
  end

  def disconnect
    @server.log(:disconnect)
    @connected = false
  end

  def disconnected?
    !@connected
  end

  def select(name)
    @server.log(:select, name)
    open_mailbox(name)
  end

  def examine(name)
    @server.log(:examine, name)
    open_mailbox(name)
  end

  def uid_search(keys, _charset = nil)
    @server.log(:uid_search, keys)
    @mailbox.messages.map(&:uid)
  end

  def uid_fetch(uid, attrs)
    @server.log(:uid_fetch, uid, attrs)
    message = @mailbox.messages.find { |m| m.uid == uid.to_i }
    return [] unless message
    [FetchData.new({ 'RFC822' => message.rfc822, 'FLAGS' => message.flags.dup })]
  end

  def uid_store(uid, attr, flags)
    @server.log(:uid_store, uid, attr, flags)
    message = @mailbox.messages.find { |m| m.uid == uid.to_i }
    message.flags |= flags if message
    if @server.drop_for_store?(uid.to_i)
      @connected = false
      raise EOFError, 'connection dropped before delete confirmation receipt'
    end
    []
  end

  def uid_expunge(uids)
    @server.log(:uid_expunge, uids)
    @mailbox.messages.reject! { |m| uids.include?(m.uid) && deleted?(m) }
    []
  end

  def expunge
    @server.log(:expunge)
    @mailbox.messages.reject! { |m| deleted?(m) }
    []
  end

  private

  def open_mailbox(name)
    @mailbox = @server.mailbox(name)
    @responses = { 'UIDVALIDITY' => [@mailbox.uidvalidity] }
    true
  end

  def deleted?(message)
    message.flags.any? { |flag| flag.to_s.casecmp('deleted').zero? }
  end
end

RSpec.describe Mail::RetentionBackend do
  let(:server) { RetentionFakeServer.new }
  let(:retriever) do
    Mail::IMAP.new(:address   => 'imap.retention.example',
                   :port      => 993,
                   :user_name => 'retention',
                   :password  => 'secret')
  end
  let(:backend) { Mail::RetentionBackend.new(retriever) }

  before(:each) do
    allow(Net::IMAP).to receive(:new) { RetentionFakeImap.new(server) }
    server.open_mailbox('Archive', 1001, [
      RetentionFakeServer::Message.new(1, [], "Subject: first approved\r\n\r\napproved one\r\n"),
      RetentionFakeServer::Message.new(2, [], "Subject: second approved\r\n\r\napproved two\r\n"),
      # Not part of this retention run; already flagged \Deleted by another flow.
      RetentionFakeServer::Message.new(3, [Net::IMAP::DELETED], "Subject: other flow\r\n\r\nnot in scope\r\n"),
    ])
  end

  def remaining_uids(name = 'Archive')
    server.mailbox(name).messages.map(&:uid)
  end

  describe 'read-only search' do
    it 'uses the original read-only interface (EXAMINE) and writes nothing' do
      result = backend.search(:mailbox => 'Archive')

      expect(result.uids).to eq [1, 2, 3]
      expect(result.uidvalidity).to eq 1001
      expect(result.server).to eq 'imap.retention.example:993'
      expect(result.messages.map { |m| m.subject }).to eq ['first approved', 'second approved', 'other flow']

      expect(server.calls_for(:examine)).not_to be_empty
      expect(server.calls_for(:select)).to be_empty
      expect(server.calls_for(:uid_store)).to be_empty
      expect(server.calls_for(:uid_expunge)).to be_empty
      expect(server.calls_for(:expunge)).to be_empty
      expect(remaining_uids).to eq [1, 2, 3]
    end

    it 'still serves plain read-only Mail.find through the original interface' do
      Mail.defaults do
        retriever_method :imap, :address => 'imap.retention.example', :port => 993,
                                :user_name => 'retention', :password => 'secret'
      end

      messages = Mail.find(:mailbox => 'Archive', :read_only => true, :count => :all)

      expect(messages.size).to eq 3
      expect(server.calls_for(:examine)).not_to be_empty
      expect(server.calls_for(:select)).to be_empty
      expect(remaining_uids).to eq [1, 2, 3]
    end
  end

  describe 'approval scope' do
    it 'binds server, mailbox, UIDVALIDITY and the matched UIDs' do
      result = backend.search(:mailbox => 'Archive')
      approval = backend.approve(result, :uids => [2, 1])

      expect(approval.server).to eq 'imap.retention.example:993'
      expect(approval.mailbox).to eq 'Archive'
      expect(approval.uidvalidity).to eq 1001
      expect(approval.uids).to eq [1, 2]
    end

    it 'refuses UIDs outside the search result' do
      result = backend.search(:mailbox => 'Archive')

      expect {
        backend.approve(result, :uids => [1, 99])
      }.to raise_error(Mail::RetentionBackend::ApprovalScopeError, /99/)
    end

    it 'refuses to dispose an approval bound to another server' do
      result = backend.search(:mailbox => 'Archive')
      approval = backend.approve(result, :uids => [1])
      other = Mail::RetentionBackend.new(Mail::IMAP.new(:address => 'imap.other.example', :port => 993))

      expect {
        other.dispose(approval)
      }.to raise_error(Mail::RetentionBackend::ApprovalScopeError)
      expect(server.calls_for(:uid_store)).to be_empty
    end
  end

  describe 'interrupted disposal and recovery' do
    it 'resumes in the same generation and never touches out-of-scope or other-flow mail' do
      result = backend.search(:mailbox => 'Archive')
      approval = backend.approve(result, :uids => [1, 2])

      # 尚未发出: nothing issued yet.
      expect(backend.states(approval)).to eq(1 => :pending, 2 => :pending)

      # First run: the connection drops before the delete confirmation
      # receipt for UID 2 arrives (the flag does land server-side).
      server.drop_connection_before_confirming_store_of(2)
      backend.dispose(approval)

      # 已确认处置 vs 结果未确认.
      expect(backend.states(approval)).to eq(1 => :confirmed, 2 => :unknown)
      expect(server.calls_for(:uid_store).map { |c| c[1] }).to eq [1, 2]
      expect(server.calls_for(:uid_expunge)).to be_empty
      expect(remaining_uids).to eq [1, 2, 3]

      # Second run: reads back the unknown record, continues safely in the
      # same generation, and finishes without re-issuing UID 2.
      backend.dispose(approval)

      expect(backend.states(approval)).to eq(1 => :confirmed, 2 => :confirmed)
      expect(server.calls_for(:uid_store).map { |c| c[1] }).to eq [1, 2]

      # Expunge was scoped to the approved UIDs only.
      expect(server.calls_for(:uid_expunge)).to eq [[:uid_expunge, [1, 2]]]
      expect(server.calls_for(:expunge)).to be_empty

      # Approved records are gone; the out-of-scope record flagged by
      # another flow was not swept up.
      expect(remaining_uids).to eq [3]
    end
  end

  describe 'mailbox generation change' do
    it 'rejects stale approvals and never applies reused UID numbers to new mail' do
      result = backend.search(:mailbox => 'Archive')
      approval = backend.approve(result, :uids => [1, 2])
      backend.dispose(approval)
      expect(remaining_uids).to eq [3]
      store_calls_before = server.calls_for(:uid_store).length

      # The server reopens the same-named mailbox: new UIDVALIDITY, and a
      # new, unrelated message reuses UID 1.
      server.reopen_mailbox('Archive', 2002, [
        RetentionFakeServer::Message.new(1, [], "Subject: fresh mail\r\n\r\nreused uid 1\r\n"),
      ])

      expect {
        backend.dispose(approval)
      }.to raise_error(Mail::RetentionBackend::StaleGenerationError, /re-approval/)

      # The reused number was not applied to the new mail.
      expect(server.calls_for(:uid_store).length).to eq store_calls_before
      expect(server.calls_for(:uid_expunge).length).to eq 1
      expect(remaining_uids).to eq [1]

      # Re-approval binds the new generation; the fresh ledger starts pending.
      new_result = backend.search(:mailbox => 'Archive')
      expect(new_result.uidvalidity).to eq 2002
      new_approval = backend.approve(new_result, :uids => [1])
      expect(backend.states(new_approval)).to eq(1 => :pending)

      backend.dispose(new_approval)
      expect(backend.states(new_approval)).to eq(1 => :confirmed)
      expect(remaining_uids).to eq []
    end
  end
end
