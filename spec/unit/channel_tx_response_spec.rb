# -*- coding: utf-8 -*-
# frozen_string_literal: true
require "spec_helper"

describe Bunny::Channel do
  # A late `tx.commit-ok` from a transaction that timed out must never be
  # taken as the success of the next commit. The tests drive the response
  # handling directly, without a broker.

  class TxTestConnection
    attr_reader :logger, :mutex_impl, :continuation_timeout, :transport_write_timeout
    attr_accessor :threaded, :sent_frames

    def initialize
      @logger = Logger.new(IO::NULL)
      @mutex_impl = ::Mutex
      @threaded = true
      @continuation_timeout = 50
      @transport_write_timeout = 0.05
      @sent_frames = []
    end

    def register_channel(_channel); end

    def send_frame(frame)
      @sent_frames << frame
      frame
    end
  end

  let(:connection) { TxTestConnection.new }
  subject { described_class.new(connection, 1) }

  def send_response_async(channel, method)
    Thread.new do
      sleep 0.01
      channel.handle_method(method)
    end
  end

  it "matches a commit-ok to the commit that sent it" do
    responder = send_response_async(subject, AMQ::Protocol::Tx::SelectOk.new)
    subject.tx_select
    responder.join

    responder = send_response_async(subject, AMQ::Protocol::Tx::CommitOk.new)
    response = subject.tx_commit
    responder.join

    expect(response).to be_a(AMQ::Protocol::Tx::CommitOk)
  end

  it "raises TransactionOutcomeUnknown when the commit response timeout expires" do
    responder = send_response_async(subject, AMQ::Protocol::Tx::SelectOk.new)
    subject.tx_select
    responder.join

    expect { subject.tx_commit }.to raise_error(Bunny::Channel::TransactionOutcomeUnknown)
  end

  it "refuses further transactional operations after an uncertain outcome" do
    responder = send_response_async(subject, AMQ::Protocol::Tx::SelectOk.new)
    subject.tx_select
    responder.join

    begin
      subject.tx_commit
    rescue Bunny::Channel::TransactionOutcomeUnknown
      # expected
    end

    expect { subject.tx_commit }.to raise_error(Bunny::Channel::TransactionOutcomeUnknown, /reopen the channel/)
  end
end
