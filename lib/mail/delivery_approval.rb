# encoding: utf-8
# frozen_string_literal: true
require 'digest'
require 'securerandom'

module Mail
  # Binds a delivery approval to the exact SMTP envelope and the reviewed
  # content of a message.
  #
  # Mail runs delivery interceptors immediately before handing a message to a
  # delivery method.  An interceptor is allowed to add normal metadata such as
  # tracking headers, but it must not silently change who receives the message
  # or what they receive after an approval has been recorded.
  #
  #   mail = Mail.new do
  #     from    'notifications@example.test'
  #     to      'oncall@example.test'
  #     subject 'Scheduled notification'
  #     body    'The reviewed body'
  #   end
  #
  #   approval = mail.approve_delivery!
  #   mail.deliver
  #
  # The approval records:
  #
  # * the SMTP envelope sender and recipients (+smtp_envelope_from+ and
  #   +smtp_envelope_to+),
  # * the reviewed header fields, excluding headers explicitly allowed to
  #   change, and
  # * a digest of the reviewed body and any MIME parts.
  #
  # By default, tracking metadata headers (+X-Tracking-*+ and similar) may be
  # added or changed after approval.  Callers can pass +:allowed_headers+ to
  # replace that default with their own exact names or regular expressions.
  #
  # A message without an approval keeps the historical Mail behaviour.  Once an
  # approval is attached, Mail verifies the message after interceptors have run
  # and before the delivery method is called.  A blocked delivery leaves the
  # approval and its reviewed snapshot attached so that the reviewed version is
  # still available for audit or a later retry.
  class DeliveryApproval
    # Raised when an interceptor changed the envelope or reviewed content
    # beyond the allowed metadata whitelist.
    class Mismatch < StandardError
      attr_reader :verification

      def initialize(verification)
        @verification = verification
        super("delivery approval #{verification.approval.id} no longer matches the message: #{verification.description}")
      end
    end

    # Default metadata headers an interceptor may add without invalidating a
    # delivery approval.  The names are only metadata: none of them select a
    # recipient or alter the reviewed body.
    DEFAULT_ALLOWED_HEADERS = [
      /\Ax-tracking[-_]/i,
      /\Ax-mailtrack[-_]/i,
      /\Ax-campaign[-_]/i,
      'x-request-id',
      'x-correlation-id'
    ].freeze

    # The outcome of comparing a message against an approval.
    class Verification
      attr_reader :approval, :status, :changes, :metadata_changes, :message

      def initialize(approval, message, status, changes = {}, metadata_changes = [])
        @approval = approval
        @message = message
        @status = status
        @changes = changes
        @metadata_changes = metadata_changes
      end

      def approved?
        status != :blocked
      end

      def blocked?
        status == :blocked
      end

      # True when only whitelisted metadata changed.
      def metadata_only?
        status == :approved_with_metadata
      end

      # True when the reviewed envelope sender or recipients changed.
      def envelope_changed?
        !!(changes[:envelope_from] || changes[:envelope_to])
      end

      # True when reviewed content outside the metadata whitelist changed.
      def content_changed?
        !!(changes[:body] || changes[:headers])
      end

      def description
        return 'approved' if approved? && metadata_changes.empty?
        return "approved with metadata changes: #{metadata_changes.join(', ')}" if approved?

        parts = []
        parts << 'envelope sender' if changes[:envelope_from]
        parts << 'envelope recipients' if changes[:envelope_to]
        if (header_changes = changes[:headers])
          names = header_changes[:added] + header_changes[:removed] + header_changes[:changed]
          parts << "headers (#{names.join(', ')})" unless names.empty?
        end
        parts << 'body' if changes[:body]
        parts.join(', ')
      end
    end

    # The action Mail actually took.  Observers can inspect this through
    # Mail::Message#delivery_outcome.
    class Outcome
      attr_reader :action, :verification, :approval, :reviewed_message

      def initialize(action, verification, approval, reviewed_message)
        @action = action
        @verification = verification
        @approval = approval
        @reviewed_message = reviewed_message
      end

      def blocked?
        action == :blocked
      end

      def delivered?
        action == :delivered
      end

      def skipped?
        action == :skipped
      end

      def failed?
        action == :failed
      end
    end

    Fingerprint = Struct.new(:envelope_from, :envelope_to, :headers, :metadata_headers, :body_digest, keyword_init: true)

    attr_reader :id, :approved_at, :allowed_headers, :envelope_from, :envelope_to,
                :content_digest, :reviewed_message

    # Captures the current envelope and reviewed content of +message+.
    #
    # The message is prepared with +ready_to_send!+ first so that generated
    # bookkeeping fields (Date, Message-ID, MIME-Version and content headers)
    # exist in both the approval and the later delivery.
    def self.capture(message, allowed_headers: nil)
      new(message, allowed_headers: allowed_headers)
    end

    # Compares +message+ with the captured approval and returns a
    # Verification.  The message is not modified.
    def verify(message)
      current = self.class.fingerprint_for(message, allowed_headers)

      changes = {}
      changes[:envelope_from] = [@fingerprint.envelope_from, current.envelope_from] if @fingerprint.envelope_from != current.envelope_from
      changes[:envelope_to] = [@fingerprint.envelope_to, current.envelope_to] if @fingerprint.envelope_to != current.envelope_to

      header_changes = diff_manifests(@fingerprint.headers, current.headers)
      changes[:headers] = header_changes unless header_changes[:added].empty? && header_changes[:removed].empty? && header_changes[:changed].empty?
      changes[:body] = true if @fingerprint.body_digest != current.body_digest

      metadata_changes = diff_metadata(@fingerprint.metadata_headers, current.metadata_headers)

      status =
        if changes.empty?
          metadata_changes.empty? ? :approved : :approved_with_metadata
        else
          :blocked
        end

      Verification.new(self, message, status, changes, metadata_changes)
    end

    def initialize(message, allowed_headers: nil)
      @id = SecureRandom.hex(8)
      @approved_at = Time.now.utc
      @allowed_headers = normalize_allowed_headers(allowed_headers)
      message.ready_to_send!
      @fingerprint = self.class.fingerprint_for(message, @allowed_headers)
      @envelope_from = @fingerprint.envelope_from
      @envelope_to = @fingerprint.envelope_to
      @content_digest = @fingerprint.body_digest
      @reviewed_message = self.class.snapshot(message)
    end

    # :nodoc:
    def self.fingerprint_for(message, allowed_headers)
      headers = Hash.new { |hash, key| hash[key] = [] }
      metadata_headers = Hash.new { |hash, key| hash[key] = [] }

      message.header.fields.each do |field|
        name = field.name.to_s.downcase
        value = field.value.to_s
        if allowed_header?(name, allowed_headers)
          metadata_headers[name] << value
        else
          headers[name] << value
        end
      end

      Fingerprint.new(
        :envelope_from => message.smtp_envelope_from.to_s,
        :envelope_to => Array(message.smtp_envelope_to).map(&:to_s),
        :headers => headers,
        :metadata_headers => metadata_headers,
        :body_digest => body_digest(message, allowed_headers)
      )
    end

    # :nodoc:
    def self.allowed_header?(name, allowed_headers)
      allowed_headers.any? do |candidate|
        candidate.is_a?(Regexp) ? candidate.match?(name) : candidate.to_s.casecmp?(name)
      end
    end

    # :nodoc:
    # Makes an independent copy of the message as it looked at approval time.
    # The delivery method is deliberately not copied: approvals are runtime
    # state, not part of the message that is handed to a transport.
    def self.snapshot(message)
      copy = message.dup
      begin
        copy.instance_variable_set(:@header, Marshal.load(Marshal.dump(message.header)))
        copy.instance_variable_set(:@body, Marshal.load(Marshal.dump(message.body)))
      rescue TypeError
        # Fall back to an encoded copy when a header or body holds an object
        # that cannot be marshalled.  The encoded form still preserves the
        # reviewed content; the envelope is restored explicitly below.
        copy = Mail.new(message.encoded)
        # Bcc is intentionally omitted from #encoded, but it is part of the
        # reviewed recipients and must remain visible in the snapshot.
        copy.bcc = message.bcc if message.bcc && !message.bcc.empty?
      end
      copy.instance_variable_set(:@body_raw, nil)
      copy.instance_variable_set(:@delivery_approval, nil)
      copy.instance_variable_set(:@delivery_outcome, nil)
      copy.instance_variable_set(:@delivery_failed, nil)
      copy.smtp_envelope_from = message.smtp_envelope_from
      copy.smtp_envelope_to = Array(message.smtp_envelope_to).dup
      copy
    end

    # :nodoc:
    def self.body_digest(message, allowed_headers = DEFAULT_ALLOWED_HEADERS)
      digest = Digest::SHA256.new

      if message.multipart?
        feed(digest, 'multipart', message.parts.length.to_s)
        message.parts.each { |part| digest_part(part, digest, allowed_headers) }
      else
        feed(digest, 'body', message.body.decoded)
      end

      digest.hexdigest
    end

    # :nodoc:
    def self.digest_part(part, digest, allowed_headers)
      headers = part.header.fields.reject { |field| allowed_header?(field.name.to_s.downcase, allowed_headers) }
      headers.sort_by { |field| field.name.to_s.downcase }.each do |field|
        feed(digest, "part-header:#{field.name.to_s.downcase}", field.value)
      end

      if part.multipart?
        feed(digest, 'part-multipart', part.parts.length.to_s)
        part.parts.each { |child| digest_part(child, digest, allowed_headers) }
      else
        feed(digest, 'part-body', part.body.decoded)
      end
    end

    # :nodoc:
    def self.feed(digest, label, value)
      bytes = value.to_s.b
      digest << label << "\x00" << bytes.bytesize.to_s << "\x00" << bytes << "\x00"
    end

    private_class_method :digest_part, :feed

    private

    def normalize_allowed_headers(allowed_headers)
      return DEFAULT_ALLOWED_HEADERS if allowed_headers.nil?

      Array(allowed_headers).map do |candidate|
        candidate.is_a?(Regexp) ? candidate : candidate.to_s.downcase
      end.freeze
    end

    def diff_manifests(approved, current)
      approved_names = approved.keys
      current_names = current.keys

      {
        :added => (current_names - approved_names).sort,
        :removed => (approved_names - current_names).sort,
        :changed => (approved_names & current_names).select { |name| approved[name] != current[name] }.sort
      }
    end

    def diff_metadata(approved, current)
      names = (approved.keys | current.keys)
      names.select { |name| approved[name] != current[name] }.sort
    end
  end
end
