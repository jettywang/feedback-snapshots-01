# encoding: utf-8
# frozen_string_literal: true
require 'spec_helper'
require 'tmpdir'
require 'json'

RSpec.describe Mail::ArchiveDelivery do
  let(:root) { Dir.mktmpdir('mail-archive') }

  let(:mail) do
    Mail.new do
      from    'sender@example.test'
      to      'alice@example.test, bob@example.test'
      subject 'archived message'
      body    'payload that must be readable again'
      message_id '<fixture-message-id@archive.test>'
    end
  end

  after(:each) do
    FileUtils.remove_entry(root) if File.directory?(root)
  end

  def build_delivery(overrides = {})
    settings = {
      :location => root,
      :approved_recipients => ['alice@example.test']
    }.merge(overrides)
    described_class.new(settings)
  end

  def receipt_for(receipts, address)
    receipts.find { |receipt| receipt[:recipient] == address }
  end

  describe 'recipient approval and partitioning' do
    it 'writes approved recipients into their own directory and rejects the rest' do
      delivery = build_delivery
      receipts = delivery.deliver!(mail)

      alice = receipt_for(receipts, 'alice@example.test')
      bob = receipt_for(receipts, 'bob@example.test')

      expect(alice[:status]).to eq 'written'
      expect(bob[:status]).to eq 'pending_approval'

      expect(alice[:path]).to start_with(File.join(root, 'alice@example.test'))
      expect(File.file?(alice[:path])).to be_truthy
      expect(bob[:path]).to be_nil
      expect(File.directory?(File.join(root, 'bob@example.test'))).to be_falsey
    end

    it 'keeps each recipient partition separate' do
      delivery = build_delivery(:approved_recipients =>
        ['alice@example.test', 'bob@example.test'])
      delivery.deliver!(mail)

      partitions = Dir.children(root).select { |entry| File.directory?(File.join(root, entry)) }
      expect(partitions.sort).to eq ['alice@example.test', 'bob@example.test']
    end

    it 'does not create any file for a recipient awaiting approval' do
      build_delivery.deliver!(mail)

      expect(Dir.glob(File.join(root, '**', '*bob*'))).to be_empty
    end
  end

  describe 'receipts' do
    it 'returns one receipt per recipient and persists them in the manifest' do
      receipts = build_delivery.deliver!(mail)

      expect(receipts.map { |receipt| receipt[:recipient] })
        .to match_array(['alice@example.test', 'bob@example.test'])

      manifest = JSON.parse(File.read(File.join(root, described_class::MANIFEST_FILE)))
      expect(manifest['receipts'].size).to eq 2
      expect(manifest['receipts'].map { |entry| entry['recipient'] })
        .to match_array(['alice@example.test', 'bob@example.test'])
    end

    it 'matches every written receipt back to the exact bytes on disk' do
      delivery = build_delivery
      receipts = delivery.deliver!(mail)
      written = receipts.select { |receipt| receipt[:status] == 'written' }

      written.each do |receipt|
        stored = File.read(receipt[:path])
        expect(Digest::SHA256.hexdigest(stored)).to eq receipt[:sha256]
        expect(stored).to include('payload that must be readable again')
      end
    end

    it 'reads archived content back through the delivery method' do
      delivery = build_delivery
      receipts = delivery.deliver!(mail)
      alice = receipt_for(receipts, 'alice@example.test')

      expect(delivery.read_receipt(alice)).to eq "#{mail.encoded}\r\n\r\n"
      expect(delivery.read_receipt(receipt_for(receipts, 'bob@example.test'))).to be_nil
    end
  end

  describe 'abort and resume' do
    it 'marks the aborted recipient while keeping successful recipients separate' do
      delivery = build_delivery(
        :approved_recipients => ['alice@example.test', 'bob@example.test'],
        :abort_after_partial => ['bob@example.test']
      )
      receipts = delivery.deliver!(mail)

      alice = receipt_for(receipts, 'alice@example.test')
      bob = receipt_for(receipts, 'bob@example.test')

      expect(alice[:status]).to eq 'written'
      expect(bob[:status]).to eq 'aborted'
      expect(bob[:path]).to end_with(described_class::PARTIAL_SUFFIX)
      expect(File.file?(bob[:path])).to be_truthy
      expect(Dir.children(File.join(root, 'bob@example.test')))
        .to all(end_with(described_class::PARTIAL_SUFFIX))
      expect(File.file?(alice[:path])).to be_truthy
    end

    it 'resumes an aborted write on the next delivery and commits the final file' do
      first = build_delivery(
        :approved_recipients => ['alice@example.test', 'bob@example.test'],
        :abort_after_partial => ['bob@example.test']
      )
      first.deliver!(mail)

      resumed_delivery = build_delivery(
        :approved_recipients => ['alice@example.test', 'bob@example.test']
      )
      receipts = resumed_delivery.deliver!(mail)
      bob = receipt_for(receipts, 'bob@example.test')

      expect(bob[:status]).to eq 'written'
      expect(bob[:resumed]).to be_truthy
      expect(bob[:attempt]).to eq 2
      expect(bob[:path]).not_to end_with(described_class::PARTIAL_SUFFIX)
      expect(File.file?(bob[:path])).to be_truthy
      expect(Dir.children(File.join(root, 'bob@example.test')))
        .to all(end_with('.eml'))

      expect(Digest::SHA256.hexdigest(File.read(bob[:path]))).to eq bob[:sha256]
    end

    it 'stays aborted while still configured to abort, without touching other recipients' do
      settings = {
        :location => root,
        :approved_recipients => ['bob@example.test'],
        :abort_after_partial => ['bob@example.test']
      }
      described_class.new(settings.dup).deliver!(mail)
      receipts = described_class.new(settings.dup).deliver!(mail)
      bob = receipt_for(receipts, 'bob@example.test')

      expect(bob[:status]).to eq 'aborted'
      expect(bob[:attempt]).to eq 2
      expect(Dir.children(File.join(root, 'bob@example.test')))
        .to all(end_with(described_class::PARTIAL_SUFFIX))
    end
  end

  describe 'repeated delivery' do
    it 'overwrites the same partition file idempotently for the same message id' do
      delivery = build_delivery
      first = receipt_for(delivery.deliver!(mail), 'alice@example.test')
      second = receipt_for(delivery.deliver!(mail), 'alice@example.test')

      expect(second[:path]).to eq first[:path]
      expect(second[:attempt]).to eq 2
      expect(second[:resumed]).to be_falsey
      expect(Dir.children(File.join(root, 'alice@example.test')).size).to eq 1
      expect(Digest::SHA256.hexdigest(File.read(first[:path]))).to eq second[:sha256]
    end
  end

  describe 'path safety' do
    it 'sanitizes hostile addresses inside the archive location' do
      evil_mail = Mail.new do
        from 'sender@example.test'
        to   '../../../../../../../../tmp/pwn'
        body 'escape attempt'
      end

      delivery = build_delivery(:approved_recipients => ['../../../../../../../../tmp/pwn'])
      receipts = delivery.deliver!(evil_mail)
      receipt = receipts.first

      expect(receipt[:status]).to eq 'written'
      expect(receipt[:path]).to start_with(root)
      expect(File.exist?(File.join(root, '..', '..', 'pwn'))).to be_falsey
    end
  end
end
