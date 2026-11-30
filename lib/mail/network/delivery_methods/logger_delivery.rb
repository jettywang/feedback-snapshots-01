require 'mail/smtp_envelope'

module Mail
  # Rehearses delivery by writing a redacted envelope summary to a logger.
  #
  # The raw message, its contents and its recipient addresses are never
  # logged. The summary (see SmtpEnvelope#log_summary) is derived from the
  # real SMTP envelope and only exposes the Message-ID, the envelope from
  # and the number of envelope recipients, so shared logs stay readable by
  # on-call staff without leaking Bcc recipients or other destinations.
  class LoggerDelivery
    attr_reader :logger, :severity, :settings

    def initialize(settings)
      @settings = settings
      @logger   = settings.fetch(:logger) { default_logger }
      @severity = derive_severity(settings[:severity])
    end

    def deliver!(mail)
      envelope = Mail::SmtpEnvelope.new(mail)
      logger.log(severity) { envelope.log_summary }
    end

    private
      def default_logger
        require 'logger'
        ::Logger.new($stdout)
      end

      def derive_severity(severity)
        case severity
        when nil
          Logger::INFO
        when Integer
          severity
        else
          Logger.const_get(severity.to_s.upcase)
        end
      end
  end
end
