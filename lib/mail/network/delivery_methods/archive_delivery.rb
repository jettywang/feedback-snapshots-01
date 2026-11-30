# frozen_string_literal: true
require 'digest'
require 'fileutils'
require 'json'
require 'mail/smtp_envelope'

module Mail
  # Raised to model a delivery process stopping while a message is being
  # written.  The partial file stays on disk so a later delivery can resume.
  class ArchiveAborted < StandardError; end

  # ArchiveDelivery writes each sent message into a per-recipient directory on
  # the local filesystem.  Recipients are only archived when their address is
  # listed in +:approved_recipients+; every other address is reported as
  # pending approval and never touches the disk.
  #
  # Each address is processed independently, so one recipient failing or
  # aborting mid-write never affects the others.  Writes are committed
  # atomically: the message is first written to a +.partial+ file and only
  # renamed onto the final path once the whole payload is on disk.  A delivery
  # that stops during the write leaves the +.partial+ behind, which the next
  # delivery picks up and resumes.
  #
  # The return value of +deliver!+ (also exposed as +last_receipts+) is an
  # array of receipt hashes, one per recipient, whose +status+ is one of:
  #
  # * +written+          - the message is safely stored and readable
  # * +pending_approval+ - the recipient is not approved, nothing was written
  # * +aborted+          - a write stopped before it could be committed
  #
  # Every receipt points at the file it belongs to (or +nil+) and carries the
  # SHA-256 of the stored payload, so receipts can be matched back to the
  # exact bytes on disk.  The same receipts are persisted atomically in
  # +receipts.json+ at the archive root.
  class ArchiveDelivery
    MANIFEST_FILE = 'receipts.json'
    PARTIAL_SUFFIX = '.partial'

    attr_accessor :settings
    attr_reader :last_receipts

    def initialize(values = {})
      self.settings = {
        :location => './mails',
        :approved_recipients => [],
        # Addresses whose write is interrupted after the payload reaches the
        # partial file but before the atomic commit.  Used to model a process
        # exiting mid-write; remove an address to resume it on the next send.
        :abort_after_partial => []
      }.merge!(values)
      @manifest = nil
    end

    # Returns the receipts persisted from previous deliveries.
    def manifest
      @manifest ||= load_manifest
    end

    def deliver!(mail)
      envelope = Mail::SmtpEnvelope.new(mail)
      FileUtils.mkdir_p(settings[:location])

      @last_receipts = envelope.to.uniq.map do |address|
        process_recipient(address, envelope.message)
      end

      persist_manifest
      @last_receipts
    end

    # Reads a previously archived message back from disk.  Returns nil when the
    # receipt does not point at a readable archive file.
    def read_receipt(receipt)
      path = receipt[:path] || receipt['path']
      return nil if path.nil? || !File.file?(path)
      File.read(path)
    end

    private

    def process_recipient(address, message)
      dir = recipient_dir(address)
      final_path = File.join(dir, mail_file_name(message))
      partial_path = final_path + PARTIAL_SUFFIX
      attempt = next_attempt(address)

      return pending_receipt(address, attempt) unless approved?(address)

      FileUtils.mkdir_p(dir)
      resuming = File.exist?(partial_path)
      write_payload(partial_path, final_path, message, address)

      written_receipt(address, final_path, message, attempt, resuming)
    rescue StandardError => error
      aborted_receipt(address, partial_path, attempt, error)
    end

    def write_payload(partial_path, final_path, message, address)
      File.open(partial_path, File::WRONLY | File::CREAT | File::TRUNC, 0o600) do |file|
        file.write(message)
        file.write("\r\n\r\n")
        file.flush
        file.fsync
      end

      if aborting?(address)
        raise ArchiveAborted, "delivery aborted for #{address} before commit"
      end

      File.rename(partial_path, final_path)
    end

    def next_attempt(address)
      previous = manifest['receipts'].select { |entry| entry['recipient'] == address }
      (previous.map { |entry| entry['attempt'].to_i }.max || 0) + 1
    end

    def approved?(address)
      settings[:approved_recipients].map(&:to_s).include?(address.to_s)
    end

    def aborting?(address)
      settings[:abort_after_partial].map(&:to_s).include?(address.to_s)
    end

    def recipient_dir(address)
      File.join(settings[:location], sanitize(address))
    end

    def mail_file_name(message)
      message_id = message[/^Message-ID: .*?<([^>]+)>/i, 1]
      message_id ||= Digest::SHA256.hexdigest(message)
      "#{sanitize(message_id)}.eml"
    end

    # Only keep filesystem-safe characters and always take the basename so an
    # address or message id can never escape the archive directory.
    def sanitize(value)
      File.basename(value.to_s.gsub(/[^A-Za-z0-9._@\-+]/, '_'))
    end

    def written_receipt(address, path, message, attempt, resuming)
      {
        :recipient => address,
        :status => 'written',
        :attempt => attempt,
        :resumed => resuming,
        :path => path,
        :sha256 => Digest::SHA256.hexdigest("#{message}\r\n\r\n"),
        :bytes => File.size(path),
        :updated_at => timestamp
      }
    end

    def pending_receipt(address, attempt)
      {
        :recipient => address,
        :status => 'pending_approval',
        :attempt => attempt,
        :resumed => false,
        :path => nil,
        :sha256 => nil,
        :bytes => 0,
        :updated_at => timestamp
      }
    end

    def aborted_receipt(address, partial_path, attempt, error)
      {
        :recipient => address,
        :status => 'aborted',
        :attempt => attempt,
        :resumed => false,
        :path => partial_path,
        :sha256 => nil,
        :bytes => File.exist?(partial_path) ? File.size(partial_path) : 0,
        :updated_at => timestamp,
        :error => error.message
      }
    end

    def timestamp
      Time.now.utc.strftime('%Y-%m-%dT%H:%M:%SZ')
    end

    def load_manifest
      path = File.join(settings[:location], MANIFEST_FILE)
      return { 'version' => 1, 'receipts' => [] } unless File.file?(path)
      parsed = JSON.parse(File.read(path))
      parsed.is_a?(Hash) ? parsed : { 'version' => 1, 'receipts' => [] }
    rescue JSON::ParserError
      { 'version' => 1, 'receipts' => [] }
    end

    def persist_manifest
      @manifest['version'] ||= 1
      @manifest['receipts'].concat(@last_receipts.map { |receipt| stringify(receipt) })

      path = File.join(settings[:location], MANIFEST_FILE)
      tmp_path = "#{path}.#{Process.pid}.tmp"
      File.open(tmp_path, File::WRONLY | File::CREAT | File::TRUNC, 0o600) do |file|
        file.write(JSON.pretty_generate(@manifest))
        file.flush
        file.fsync
      end
      File.rename(tmp_path, path)
    end

    def stringify(hash)
      hash.each_with_object({}) do |(key, value), memo|
        memo[key.to_s] = value
      end
    end
  end
end
