# encoding: utf-8
# frozen_string_literal: true
require 'spec_helper'

# Three normal messages. The first two deliberately share the same Date header so
# that a date-based reading of "most recent" cannot be distinguished from the
# server order. Only the server sequence is authoritative.
SAMPLES = [
  <<~MAIL,
    From: customer-one@example.com
    To: audit@example.com
    Subject: first notification
    Date: Fri, 21 Nov 1997 09:55:06 -0600
    Message-ID: <sample-1@example.com>

    first
  MAIL
  <<~MAIL,
    From: customer-two@example.com
    To: audit@example.com
    Subject: second notification
    Date: Fri, 21 Nov 1997 09:55:06 -0600
    Message-ID: <sample-2@example.com>

    second
  MAIL
  <<~MAIL
    From: customer-three@example.com
    To: audit@example.com
    Subject: third notification
    Date: Tue, 1 Jul 2003 10:52:37 +0200
    Message-ID: <sample-3@example.com>

    third
  MAIL
].freeze

# Minimal offline POP3 transport holding the samples in server order.
class SamplePop3
  attr_accessor :read_timeout

  def initialize(raws)
    @raws = raws
  end

  def mails
    @raws.each_with_index.map { |raw, index| MockPopMail.new(raw, index + 1) }
  end

  def reset; end
  def enable_ssl(*); true; end
  def start(*); block_given? ? yield(self) : self; end
  def started?; true; end
  def finish; true; end
end

# Minimal offline IMAP transport. UIDs are the server order; fetch failures can
# be injected for one UID to simulate a mid-read local error.
class SampleImap
  attr_reader :selected_mailbox
  attr_accessor :fail_uid

  def initialize(raws)
    @raws = raws
    @fail_uid = nil
  end

  def uids
    @raws.each_index.map { |index| 101 + index }
  end

  def login(*); true; end
  def select(mailbox); @selected_mailbox = mailbox; end
  def examine(mailbox); @selected_mailbox = mailbox; end
  def disconnected?; false; end
  def disconnect; true; end
  def expunge; true; end
  def uid_store(*); true; end

  def uid_search(*)
    uids
  end

  def uid_fetch(uid, _fields)
    raise IOError, 'local fetch failure' if uid == fail_uid

    index = uids.index(uid)
    message = @raws[index]
    [MockIMAPFetchData.new(message, uid, "Flag#{index}")]
  end
end

RSpec.describe Mail::RetrievalTrace do
  def trace_for(source)
    described_class.new(source)
  end

  def use_pop3
    Mail.defaults do
      retriever_method :pop3, { :address => 'localhost', :port => 995, :enable_ssl => true }
    end
    allow(Net::POP3).to receive(:new).and_return(SamplePop3.new(SAMPLES))
  end

  def use_imap
    Mail.defaults do
      retriever_method :imap, { :address => 'localhost', :port => 993, :enable_ssl => true,
                                :enable_starttls => false }
    end
    adapter = SampleImap.new(SAMPLES)
    allow(Net::IMAP).to receive(:new).and_return(adapter)
    adapter
  end

  describe "POP3 selection trace" do
    before(:each) { use_pop3 }

    it "records the query, server order, window and read messages" do
      trace = trace_for(:pop3)
      messages = Mail.find(:what => :last, :count => 2, :order => :asc, :trace => trace)

      expect(messages.map(&:message_id)).to eq(%w[sample-2@example.com sample-3@example.com])

      hash = trace.to_h
      expect(hash[:request]).to include(:what => :last, :count => 2, :order => :asc)
      expect(hash[:server_order][:basis]).to eq('pop3_message_number')
      expect(hash[:server_order][:ids]).to eq([1, 2, 3])
      expect(hash[:selection][:ids]).to eq([2, 3])
      expect(hash[:selection][:window][:one_based]).to eq('2..3')
      expect(hash[:read][:count]).to eq(2)
      expect(hash[:read][:ids]).to eq([2, 3])
      expect(hash[:complete]).to be true
      expect(hash[:unobserved_ids]).to eq([1])
      expect(trace.summary).to include('what=last', 'pop3_message_number', '2..3')
    end

    it "does not use equal Date headers to justify an order" do
      trace = trace_for(:pop3)
      Mail.first(:count => 2, :trace => trace)

      entries = trace.to_h[:read][:messages]
      expect(entries.map { |e| e[:date] }.uniq.size).to eq(1)
      expect(entries.map { |e| e[:server_id] }).to eq([1, 2])
      expect(trace.summary).to include('Equal Date headers do not establish relative order')
    end

    it "keeps the selection window independent of the returned order" do
      trace = trace_for(:pop3)
      messages = Mail.last(:count => 2, :order => :desc, :trace => trace)

      expect(messages.map(&:message_id)).to eq(%w[sample-3@example.com sample-2@example.com])
      expect(trace.to_h[:selection][:ids]).to eq([3, 2])
      expect(trace.to_h[:selection][:window][:one_based]).to eq('2..3')
    end

    it "reports only the read prefix when parsing fails halfway" do
      calls = 0
      original_new = Mail.method(:new)
      allow(Mail).to receive(:new) do |*args, &block|
        calls += 1
        raise IOError, 'local parser failure' if calls == 2

        original_new.call(*args, &block)
      end

      trace = trace_for(:pop3)
      expect do
        Mail.find(:what => :first, :count => 3, :trace => trace)
      end.to raise_error(IOError, 'local parser failure')

      hash = trace.to_h
      expect(hash[:status]).to eq(:partial)
      expect(hash[:read][:ids]).to eq([1])
      expect(hash[:failed_ids]).to eq([2])
      expect(hash[:unread_selected_ids]).to eq([2, 3])
      expect(hash[:unselected_ids]).to be_empty
      expect(hash[:unobserved_ids]).to eq([2, 3])
      expect(trace.summary).to include('only the 1 read message(s) [1] are confirmed')
    end

    it "does not claim any message when the first read fails" do
      allow(Mail).to receive(:new).and_raise(IOError, 'local parser failure')

      trace = trace_for(:pop3)
      expect do
        Mail.last(:count => 1, :trace => trace)
      end.to raise_error(IOError)

      hash = trace.to_h
      expect(hash[:status]).to eq(:failed)
      expect(hash[:read][:count]).to eq(0)
      expect(hash[:failed_ids]).to eq([3])
      expect(hash[:unread_selected_ids]).to eq([3])
      expect(trace.summary).to include('no message was read')
    end
  end

  describe "IMAP selection trace" do
    it "records UID order and the selected window" do
      use_imap
      trace = trace_for(:imap)
      messages = Mail.find(:what => :last, :count => 2, :order => :asc, :trace => trace)

      expect(messages.map(&:message_id)).to eq(%w[sample-2@example.com sample-3@example.com])

      hash = trace.to_h
      expect(hash[:request]).to include(:what => :last, :count => 2, :mailbox => 'INBOX', :keys => 'ALL')
      expect(hash[:server_order][:basis]).to eq('imap_uid')
      expect(hash[:server_order][:ids]).to eq([101, 102, 103])
      expect(hash[:selection][:ids]).to eq([102, 103])
      expect(hash[:selection][:window][:one_based]).to eq('2..3')
      expect(hash[:read][:ids]).to eq([102, 103])
      expect(hash[:complete]).to be true
    end

    it "records a fetch failure against the UID and stops claiming later messages" do
      adapter = use_imap
      adapter.fail_uid = 102

      trace = trace_for(:imap)
      expect do
        Mail.find(:what => :first, :count => 3, :trace => trace)
      end.to raise_error(IOError, 'local fetch failure')

      hash = trace.to_h
      expect(hash[:status]).to eq(:partial)
      expect(hash[:read][:ids]).to eq([101])
      expect(hash[:failed_ids]).to eq([102])
      expect(hash[:unread_selected_ids]).to eq([102, 103])
      expect(hash[:unobserved_ids]).to eq([102, 103])
      expect(trace.summary).to include('only the 1 read message(s) [101] are confirmed')
    end

    it "keeps Date headers as metadata only" do
      use_imap
      trace = trace_for(:imap)
      Mail.first(:count => 2, :trace => trace)

      dates = trace.to_h[:read][:messages].map { |entry| entry[:date] }
      expect(dates.uniq.size).to eq(1)
      expect(trace.to_h[:server_order][:basis]).to eq('imap_uid')
    end
  end

  describe "both offline adapters agree on the same samples" do
    it "selects the same three samples in server order" do
      pop_trace = trace_for(:pop3)
      imap_trace = trace_for(:imap)

      use_pop3
      pop_messages = Mail.all(:trace => pop_trace)

      use_imap
      imap_messages = Mail.all(:trace => imap_trace)

      expected = SAMPLES.map { |raw| Mail.new(raw).message_id }
      expect(pop_messages.map(&:message_id)).to eq(expected)
      expect(imap_messages.map(&:message_id)).to eq(expected)
      expect(pop_trace.to_h[:read][:count]).to eq(3)
      expect(imap_trace.to_h[:read][:count]).to eq(3)
    end
  end
end
