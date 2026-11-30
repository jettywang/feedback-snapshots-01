# encoding: utf-8
# frozen_string_literal: true
require 'spec_helper'

RSpec.describe "delivery approval across interceptors" do
  # Interceptors are registered on the Mail module, so the recorder is a
  # single object whose behaviour is swapped per example.
  class ApprovalRecordingInterceptor
    class << self
      attr_accessor :changes, :events

      def delivering_email(mail)
        events << [:interceptor, mail.to]
        changes.call(mail) if changes
      end
    end
  end

  class ApprovalRecordingObserver
    class << self
      attr_accessor :events, :deliveries_seen

      def delivered_email(mail)
        events << [:observer, mail.delivery_outcome && mail.delivery_outcome.action]
        deliveries_seen << [:observer, Mail::TestMailer.deliveries.size]
      end
    end
  end

  let(:events) { [] }
  let(:deliveries_seen) { [] }

  before do
    Mail::TestMailer.deliveries.clear
    events.clear
    deliveries_seen.clear

    ApprovalRecordingInterceptor.events = events
    ApprovalRecordingInterceptor.changes = nil
    ApprovalRecordingObserver.events = events
    ApprovalRecordingObserver.deliveries_seen = deliveries_seen

    Mail.register_interceptor(ApprovalRecordingInterceptor)
    Mail.register_observer(ApprovalRecordingObserver)
  end

  after do
    Mail.unregister_interceptor(ApprovalRecordingInterceptor)
    Mail.unregister_observer(ApprovalRecordingObserver)
    Mail::TestMailer.deliveries.clear
  end

  def notification_message
    Mail.new do
      from    'notifications@example.test'
      to      'oncall@example.test'
      cc      'backup@example.test'
      subject 'Scheduled notification'
      body    'The reviewed notification body'
    end
  end

  def deliver
    mail = notification_message
    mail.delivery_method :test
    mail
  end

  describe "a whitelisted annotation on an approved message" do
    it "keeps the approval, delivers the annotated message, and tells observers what happened" do
      mail = deliver
      approval = mail.approve_delivery!
      ApprovalRecordingInterceptor.changes = ->(message) do
        message['X-Tracking-Id'] = 'trace-abc'
        message['X-Correlation-ID'] = 'corr-1'
      end

      # 1. Before delivery the message still matches the approval; the
      # interceptor has not run yet.
      expect(mail.delivery_approved?).to be true
      expect(approval.envelope_to).to eq(['oncall@example.test', 'backup@example.test'])
      expect(approval.envelope_from).to eq('notifications@example.test')

      # 2. The test delivery method receives the same message object with the
      # added tracking header, and nothing else was altered.
      mail.deliver
      expect(Mail::TestMailer.deliveries.size).to eq(1)
      delivered = Mail::TestMailer.deliveries.first
      expect(delivered).to be(mail)
      expect(delivered['X-Tracking-Id'].value).to eq('trace-abc')
      expect(delivered.to).to eq(['oncall@example.test'])
      expect(delivered.cc).to eq(['backup@example.test'])
      expect(delivered.body.to_s).to eq('The reviewed notification body')

      # 3. The observer sees the actual action and the metadata that changed.
      expect(events).to eq([[:interceptor, ['oncall@example.test']], [:observer, :delivered]])
      expect(deliveries_seen).to eq([[:observer, 1]])
      expect(mail.delivery_outcome).to be_delivered
      verification = mail.delivery_outcome.verification
      expect(verification).to be_approved
      expect(verification.metadata_only?).to be true
      expect(verification.metadata_changes).to eq(['x-correlation-id', 'x-tracking-id'])
      expect(mail.delivery_outcome.reviewed_message).to be_nil
    end
  end

  describe "an interceptor that changes the approved envelope" do
    it "blocks delivery, leaves the reviewed snapshot, and shows observers the real action" do
      mail = deliver
      approval = mail.approve_delivery!
      ApprovalRecordingInterceptor.changes = ->(message) do
        message.to = 'somewhere-else@example.test'
      end

      # 1. The approval was recorded against the reviewed envelope.
      expect(mail.delivery_approved?).to be true

      # 2. The test delivery method is never called.
      expect { mail.deliver }.to raise_error(Mail::DeliveryApproval::Mismatch) do |error|
        expect(error.verification).to be_blocked
        expect(error.message).to include(approval.id)
      end
      expect(Mail::TestMailer.deliveries).to be_empty

      # 3. The observer is still informed, sees :blocked, and can inspect both
      # the attempted message and the version that was reviewed.
      expect(events).to eq([[:interceptor, ['oncall@example.test']], [:observer, :blocked]])
      expect(deliveries_seen).to eq([[:observer, 0]])
      expect(mail.delivery_outcome).to be_blocked
      expect(mail.delivery_outcome.verification.changes[:envelope_to]).to eq(
        [['oncall@example.test', 'backup@example.test'], ['somewhere-else@example.test', 'backup@example.test']]
      )
      expect(mail.to).to eq(['somewhere-else@example.test'])
      expect(mail.delivery_outcome.reviewed_message).not_to be(mail)
      expect(mail.delivery_outcome.reviewed_message.to).to eq(['oncall@example.test'])
      expect(mail.reviewed_message.to).to eq(['oncall@example.test'])
      expect(mail.delivery_approval).to be(approval)
    end
  end

  describe "an interceptor that changes the approved content" do
    it "blocks a rewritten body and reports the body change" do
      mail = deliver
      mail.approve_delivery!
      ApprovalRecordingInterceptor.changes = ->(message) do
        message.body = 'A different body'
      end

      expect { mail.deliver }.to raise_error(Mail::DeliveryApproval::Mismatch)
      expect(Mail::TestMailer.deliveries).to be_empty
      expect(mail.delivery_outcome).to be_blocked
      expect(mail.delivery_outcome.verification.changes[:body]).to be true
      expect(mail.delivery_outcome.reviewed_message.body.to_s).to eq('The reviewed notification body')
    end

    it "blocks a header that is not on the metadata whitelist" do
      mail = deliver
      mail.approve_delivery!
      ApprovalRecordingInterceptor.changes = ->(message) do
        message['X-Unreviewed-Note'] = 'not approved'
      end

      expect { mail.deliver }.to raise_error(Mail::DeliveryApproval::Mismatch)
      expect(Mail::TestMailer.deliveries).to be_empty
      expect(mail.delivery_outcome.verification.changes[:headers][:added]).to eq(['x-unreviewed-note'])
    end
  end

  describe "rehearsing the same message through two interceptor results" do
    it "asserts the approval, the actual delivery, and the observer data in order" do
      template = {
        :from => 'notifications@example.test',
        :to => 'oncall@example.test',
        :cc => 'backup@example.test',
        :subject => 'Scheduled notification',
        :body => 'The reviewed notification body'
      }

      # First result: a legitimate tracking header is added.
      first = Mail.new(template)
      first.delivery_method :test
      first.message_id = '<plan-1@example.test>'
      first_approval = first.approve_delivery!
      expect(first.delivery_approved?).to be true
      expect(first_approval.envelope_to).to eq(['oncall@example.test', 'backup@example.test'])

      ApprovalRecordingInterceptor.changes = ->(message) do
        message['X-Tracking-Id'] = 'trace-1'
      end
      first.deliver

      expect(Mail::TestMailer.deliveries.size).to eq(1)
      expect(Mail::TestMailer.deliveries.first['X-Tracking-Id'].value).to eq('trace-1')
      expect(first.delivery_outcome.action).to eq(:delivered)
      expect(first.delivery_outcome.verification.metadata_only?).to be true

      # Second result: the same reviewed content is redirected to another
      # recipient list.
      second = Mail.new(template)
      second.delivery_method :test
      second.message_id = '<plan-1@example.test>'
      second_approval = second.approve_delivery!
      expect(second.delivery_approved?).to be true
      expect(second_approval.envelope_to).to eq(['oncall@example.test', 'backup@example.test'])

      ApprovalRecordingInterceptor.changes = ->(message) do
        message.to = 'other-list@example.test'
        message.cc = nil
      end
      expect { second.deliver }.to raise_error(Mail::DeliveryApproval::Mismatch)

      expect(Mail::TestMailer.deliveries.size).to eq(1)
      expect(second.delivery_outcome.action).to eq(:blocked)
      expect(second.delivery_outcome.reviewed_message.to).to eq(['oncall@example.test'])
      expect(second.delivery_outcome.reviewed_message.cc).to eq(['backup@example.test'])

      # Observer data, in order: the first delivery was real, the second was
      # blocked and had no effect on the test mailer.
      expect(events).to eq([
        [:interceptor, ['oncall@example.test']],
        [:observer, :delivered],
        [:interceptor, ['oncall@example.test']],
        [:observer, :blocked]
      ])
      expect(deliveries_seen).to eq([[:observer, 1], [:observer, 1]])
    end
  end

  describe "an approval captured from a template preview" do
    it "applies to a separately built message with the same envelope and content" do
      preview = Mail.new(notification_message)
      preview.message_id = '<preview@example.test>'
      preview.date = 'Tue, 01 Dec 2026 00:00:00 +0000'
      approval = Mail::DeliveryApproval.capture(preview)

      mail = Mail.new(notification_message)
      mail.message_id = '<preview@example.test>'
      mail.date = 'Tue, 01 Dec 2026 00:00:00 +0000'
      mail.delivery_method :test
      mail.delivery_approval = approval

      expect(mail.delivery_approved?).to be true

      ApprovalRecordingInterceptor.changes = ->(message) do
        message['X-Tracking-Id'] = 'trace-preview'
      end
      mail.deliver

      expect(Mail::TestMailer.deliveries.size).to eq(1)
      expect(mail.delivery_outcome).to be_delivered
      expect(mail.delivery_outcome.verification.metadata_only?).to be true

      redirected = Mail.new(notification_message)
      redirected.message_id = '<preview@example.test>'
      redirected.date = 'Tue, 01 Dec 2026 00:00:00 +0000'
      redirected.delivery_method :test
      redirected.delivery_approval = approval
      ApprovalRecordingInterceptor.changes = ->(message) do
        message.smtp_envelope_to = ['other-list@example.test']
      end

      expect { redirected.deliver }.to raise_error(Mail::DeliveryApproval::Mismatch)
      expect(Mail::TestMailer.deliveries.size).to eq(1)
      expect(redirected.reviewed_message.to).to eq(['oncall@example.test'])
    end

    it "rejects attaching anything that is not an approval" do
      mail = deliver
      expect { mail.delivery_approval = :nope }.to raise_error(ArgumentError)
    end
  end

  describe "a multipart message" do
    let(:attachment_mail) do
      mail = Mail.new do
        from    'reports@example.test'
        to      'oncall@example.test'
        subject 'Reviewed report'
        body    'See the attached report'
      end
      mail.add_file(:filename => 'report.txt', :content => 'reviewed attachment')
      mail
    end

    it "allows tracking headers and blocks a changed attachment" do
      mail = attachment_mail
      mail.delivery_method :test
      mail.approve_delivery!

      ApprovalRecordingInterceptor.changes = ->(message) do
        message['X-Tracking-Id'] = 'trace-report'
      end
      mail.deliver

      expect(Mail::TestMailer.deliveries.size).to eq(1)
      expect(mail.delivery_outcome).to be_delivered

      other = attachment_mail
      other.delivery_method :test
      other.approve_delivery!(:allowed_headers => ['X-Tracking-Id'])
      ApprovalRecordingInterceptor.changes = ->(message) do
        message.attachments['report.txt'].body = 'tampered attachment'
      end

      expect { other.deliver }.to raise_error(Mail::DeliveryApproval::Mismatch)
      expect(Mail::TestMailer.deliveries.size).to eq(1)
      expect(other.delivery_outcome.verification.changes[:body]).to be true
      expect(other.reviewed_message.attachments['report.txt'].body.to_s).to eq('reviewed attachment')
    end
  end

  describe "a caller-supplied metadata whitelist" do
    it "allows only the named header and blocks other metadata additions" do
      mail = deliver
      mail.approve_delivery!(:allowed_headers => ['X-Approved-Note'])
      ApprovalRecordingInterceptor.changes = ->(message) do
        message['X-Approved-Note'] = 'ok'
      end

      expect(mail.delivery_approved?).to be true
      mail.deliver
      expect(Mail::TestMailer.deliveries.size).to eq(1)
      expect(mail.delivery_outcome).to be_delivered

      Mail::TestMailer.deliveries.clear
      other = deliver
      other.approve_delivery!(:allowed_headers => ['X-Approved-Note'])
      ApprovalRecordingInterceptor.changes = ->(message) do
        message['X-Tracking-Id'] = 'not allowed here'
      end

      expect { other.deliver }.to raise_error(Mail::DeliveryApproval::Mismatch)
      expect(Mail::TestMailer.deliveries).to be_empty
    end
  end

  describe "delivery without an approval" do
    it "keeps the historical interceptor behaviour" do
      mail = deliver
      ApprovalRecordingInterceptor.changes = ->(message) do
        message.to = 'redirected@example.test'
      end

      expect { mail.deliver }.not_to raise_error
      expect(Mail::TestMailer.deliveries.size).to eq(1)
      expect(mail.delivery_outcome).to be_delivered
      expect(mail.delivery_outcome.verification).to be_nil
      expect(mail.delivery_outcome.approval).to be_nil
    end
  end

  describe "deliver! with an approval" do
    it "also verifies after interceptors and before the delivery method" do
      mail = deliver
      mail.approve_delivery!
      ApprovalRecordingInterceptor.changes = ->(message) do
        message.smtp_envelope_to = ['redirected@example.test']
      end

      expect { mail.deliver! }.to raise_error(Mail::DeliveryApproval::Mismatch)
      expect(Mail::TestMailer.deliveries).to be_empty
      expect(mail.delivery_outcome).to be_blocked
      expect(events).to eq([[:interceptor, ['oncall@example.test']], [:observer, :blocked]])
    end
  end

  describe "a delivery interruption" do
    class ApprovalFailingDelivery
      attr_accessor :settings

      def initialize(values = {})
        @settings = values
      end

      def deliver!(mail)
        raise "smtp connection lost"
      end
    end

    it "keeps the reviewed version available to observers" do
      mail = notification_message
      mail.delivery_method ApprovalFailingDelivery
      mail.raise_delivery_errors = false
      approval = mail.approve_delivery!

      mail.deliver

      expect(events).to eq([[:interceptor, ['oncall@example.test']], [:observer, :failed]])
      expect(deliveries_seen).to eq([[:observer, 0]])
      expect(mail.delivery_outcome).not_to be_delivered
      expect(mail.delivery_outcome.action).to eq(:failed)
      expect(mail.delivery_outcome.approval).to be(approval)
      expect(mail.delivery_outcome.reviewed_message.to).to eq(['oncall@example.test'])
      expect(mail.delivery_outcome.reviewed_message.body.to_s).to eq('The reviewed notification body')
    end

    it "keeps the reviewed version when the delivery error is raised" do
      mail = notification_message
      mail.delivery_method ApprovalFailingDelivery
      mail.raise_delivery_errors = true
      approval = mail.approve_delivery!

      expect { mail.deliver }.to raise_error(RuntimeError, 'smtp connection lost')

      expect(events).to eq([[:interceptor, ['oncall@example.test']], [:observer, :failed]])
      expect(mail.delivery_outcome.action).to eq(:failed)
      expect(mail.delivery_outcome.approval).to be(approval)
      expect(mail.delivery_outcome.reviewed_message.body.to_s).to eq('The reviewed notification body')
    end

    it "does not attach a reviewed snapshot when there was no approval" do
      mail = notification_message
      mail.delivery_method ApprovalFailingDelivery
      mail.raise_delivery_errors = false

      mail.deliver

      expect(mail.delivery_outcome.action).to eq(:failed)
      expect(mail.delivery_outcome.reviewed_message).to be_nil
    end
  end

  describe "the reviewed snapshot" do
    it "is independent of later changes to the live message" do
      mail = deliver
      mail.approve_delivery!
      reviewed = mail.reviewed_message

      mail.subject = 'Changed after review'
      mail.body = 'Changed after review'
      mail['X-Tracking-Id'] = 'trace-later'
      mail.to << 'late@example.test'

      expect(reviewed.subject).to eq('Scheduled notification')
      expect(reviewed.body.to_s).to eq('The reviewed notification body')
      expect(reviewed['X-Tracking-Id']).to be_nil
      expect(reviewed.to).to eq(['oncall@example.test'])
    end
  end
end
