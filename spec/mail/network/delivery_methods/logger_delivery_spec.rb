# encoding: utf-8
require 'spec_helper'
require 'logger'
require 'stringio'

RSpec.describe "Logger Delivery Method" do
  before(:each) do
    # Reset all defaults back to original state
    Mail.defaults do
      delivery_method :smtp,
        :address              => "localhost",
        :port                 => 25,
        :domain               => 'localhost.localdomain',
        :user_name            => nil,
        :password             => nil,
        :authentication       => nil,
        :enable_starttls_auto => true
    end
  end

  let(:mail) do
    Mail.new do
      from    'dschrute@dm.com'
      to      'mscarn@dm.com'
      subject 'Beet Bandit'
    end
  end

  it "sends an email to $stdout with 'info' severity by default" do
    Mail.defaults do
      delivery_method :logger
    end

    logger = mail.delivery_method.logger

    expect(logger).to receive(:log).with(Logger::INFO) {
      Mail::SmtpEnvelope.new(mail).log_summary
    }

    mail.deliver!
  end

  it "can be configured with a custom logger and severity" do
    custom_logger = double("custom_logger")

    Mail.defaults do
      delivery_method :logger, :logger => custom_logger, :severity => :debug
    end

    expect(custom_logger).to receive(:log).with(Logger::DEBUG) {
      Mail::SmtpEnvelope.new(mail).log_summary
    }

    mail.deliver!
  end

  describe "shared-log envelope summary" do
    let(:log_buffer) { StringIO.new }
    let(:shared_logger) { Logger.new(log_buffer) }

    let(:bcc_mail) do
      Mail.new do
        from    'planner@notify.example'
        to      'oncall@notify.example'
        cc      'backup@notify.example'
        bcc     'undercover@notify.example'
        subject 'Scheduled notification plan'
        body    'do not reveal the bcc recipient'
      end
    end

    before do
      bcc_mail.message_id = '<plan-1@notify.example>'
    end

    def deliver_for_rehearsal(mail)
      Mail::LoggerDelivery.new(:logger => shared_logger).deliver!(mail)
    end

    it "identifies the plan by message-id and reports only the recipient count" do
      deliver_for_rehearsal(bcc_mail)

      output = log_buffer.string

      expect(output).to include('message-id=<plan-1@notify.example>')
      expect(output).to include('envelope-from=<planner@notify.example>')
      expect(output).to include('recipients=3')
    end

    it "hides recipient addresses, including the fictional bcc, from on-call staff" do
      deliver_for_rehearsal(bcc_mail)

      output = log_buffer.string

      expect(output).not_to include('oncall@notify.example')
      expect(output).not_to include('backup@notify.example')
      expect(output).not_to include('undercover@notify.example')
      expect(output).not_to include(bcc_mail.encoded)
    end

    it "does not mutate the message or its destinations while summarizing" do
      envelope_routing_before = bcc_mail.smtp_envelope_to.dup
      destinations_before = bcc_mail.destinations.dup
      bcc_field_before = bcc_mail.bcc.dup
      subject_before = bcc_mail.subject
      body_before = bcc_mail.body.to_s

      deliver_for_rehearsal(bcc_mail)

      expect(bcc_mail.smtp_envelope_to).to eq(envelope_routing_before)
      expect(bcc_mail.destinations).to eq(destinations_before)
      expect(bcc_mail.bcc).to eq(bcc_field_before)
      expect(bcc_mail.subject).to eq(subject_before)
      expect(bcc_mail.body.to_s).to eq(body_before)
      expect(bcc_mail.encoded).not_to include('Bcc:')
      expect(bcc_mail.smtp_envelope_to).to include('undercover@notify.example')
    end

    it "uses the real envelope when it differs from the header fields" do
      bcc_mail.smtp_envelope_from = 'bounces@mailer.notify.example'
      bcc_mail.smtp_envelope_to = ['route-one@mailer.notify.example',
                                   'route-two@mailer.notify.example']

      deliver_for_rehearsal(bcc_mail)

      output = log_buffer.string

      expect(output).to include('envelope-from=<bounces@mailer.notify.example>')
      expect(output).to include('recipients=2')
      expect(output).not_to include('planner@notify.example')
      expect(output).not_to include('route-one@mailer.notify.example')
      expect(output).not_to include('route-two@mailer.notify.example')
      expect(bcc_mail.from).to eq(['planner@notify.example'])
      expect(bcc_mail.destinations).to include('undercover@notify.example')
    end
  end

  describe "rehearsal followed by the local test mailer" do
    let(:log_buffer) { StringIO.new }

    let(:first_mail) do
      Mail.new do
        from    'planner-a@notify.example'
        to      'oncall-a@notify.example'
        bcc     'shadow-a@notify.example'
        subject 'First notification plan'
        body    'first plan body'
      end
    end

    let(:second_mail) do
      Mail.new do
        from    'planner-b@notify.example'
        to      'oncall-b@notify.example'
        cc      'backup-b@notify.example'
        bcc     'shadow-b@notify.example, shadow-b2@notify.example'
        subject 'Second notification plan'
        body    'second plan body'
      end
    end

    before do
      first_mail.message_id = '<plan-alpha@notify.example>'
      second_mail.message_id = '<plan-beta@notify.example>'

      Mail::TestMailer.deliveries.clear
    end

    def rehearse(mail)
      Mail::LoggerDelivery.new(:logger => Logger.new(log_buffer)).deliver!(mail)
    end

    def send_to_test_mailer(mail)
      mail.delivery_method :test
      mail.deliver
    end

    it "rehearses two bcc messages and then routes the originals through the test mailer" do
      [first_mail, second_mail].each do |mail|
        rehearse(mail)
        send_to_test_mailer(mail)
      end

      output = log_buffer.string

      # Each rehearsal is attributable to its own plan by message-id.
      expect(output).to include('message-id=<plan-alpha@notify.example>')
      expect(output).to include('message-id=<plan-beta@notify.example>')

      # Recipient counts come from the real envelopes:
      # first mail  = to + bcc (2), second mail = to + cc + 2 bcc (4).
      alpha_line = output.lines.find { |line| line.include?('plan-alpha') }
      beta_line = output.lines.find { |line| line.include?('plan-beta') }

      expect(alpha_line).to include('recipients=2')
      expect(beta_line).to include('recipients=4')

      # Bcc addresses never reach the shared log.
      expect(output).not_to include('shadow-a@notify.example')
      expect(output).not_to include('shadow-b@notify.example')
      expect(output).not_to include('shadow-b2@notify.example')

      # Both original messages were handed to the local test mailer.
      expect(Mail::TestMailer.deliveries.size).to eq(2)
      expect(Mail::TestMailer.deliveries.map(&:message_id)).to eq(
        ['plan-alpha@notify.example', 'plan-beta@notify.example']
      )

      delivered_first, delivered_second = Mail::TestMailer.deliveries

      # Routing on the original messages is intact after the rehearsal.
      expect(delivered_first.smtp_envelope_to).to match_array(
        ['oncall-a@notify.example', 'shadow-a@notify.example']
      )
      expect(delivered_second.smtp_envelope_to).to match_array(
        ['oncall-b@notify.example', 'backup-b@notify.example',
         'shadow-b@notify.example', 'shadow-b2@notify.example']
      )

      # And the raw messages still carry no Bcc header.
      expect(delivered_first.encoded).not_to include('Bcc:')
      expect(delivered_second.encoded).not_to include('Bcc:')
      expect(delivered_first.encoded).to include('Message-ID: <plan-alpha@notify.example>')
      expect(delivered_second.encoded).to include('Message-ID: <plan-beta@notify.example>')
    end
  end

  describe "sender and recipient validation" do
    it "should not raise errors if no sender is defined" do
      Mail.defaults do
        delivery_method :logger, :logger => Logger.new(StringIO.new)
      end

      mail = Mail.new do
        to "to@somemail.com"
        subject "Email with no sender"
        body "body"
      end

      expect(mail.smtp_envelope_from).to be_nil

      expect do
        mail.deliver
      end.to raise_error('SMTP From address may not be blank: nil')
    end

    it "should raise an error if no recipient if defined" do
      Mail.defaults do
        delivery_method :logger, :logger => Logger.new(StringIO.new)
      end

      mail = Mail.new do
        from "from@somemail.com"
        subject "Email with no recipient"
        body "body"
      end

      expect(mail.smtp_envelope_to).to eq([])

      expect do
        mail.deliver
      end.to raise_error('SMTP To address may not be blank: []')
    end
  end
end
