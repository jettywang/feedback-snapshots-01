# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "time"

class Shrine
  module Cutover
    class MappingError < Shrine::Error
    end

    # Raised when a historical record has no explicitly approved mapping.
    class MappingNotApproved < MappingError
    end

    # Raised when the bytes reached through an approved mapping do not match
    # the content digest recorded in the approval.
    class MappingContentMismatch < MappingError
    end

    # Explicit, offline-approved routing table for historical attachments.
    #
    # A mapping is identified by the coordinates stored in the historical
    # Shrine JSON (`source_storage` + `key`, e.g. `store` + the shared key)
    # and points at the storage that holds the originally approved bytes
    # (`target_storage`, e.g. `legacy`). Entries in `pending_confirmation`
    # are inventory candidates only: the read path never consults them, and
    # same-key existence in another store is never treated as approval.
    class MappingLedger
      APPROVED = "approved"
      PENDING = "pending_confirmation"
      WRITE_CONFIRMED = "write_confirmed"
      REVOKED = "revoked"

      STATUSES = [APPROVED, PENDING, WRITE_CONFIRMED, REVOKED].freeze

      attr_reader :entries, :path

      def initialize(entries = [], path: nil)
        @entries = entries.map { |attributes| Entry.new(attributes) }
        @path = path ? Pathname(path) : nil
      end

      def self.load(path)
        data = JSON.parse(File.read(path))
        new(data.fetch("entries", []), path: path)
      rescue Errno::ENOENT
        new([], path: path)
      end

      def add(attributes)
        entry = Entry.new(attributes)
        @entries << entry
        entry
      end

      # Returns the approved mapping for the exact serialized coordinates of
      # a historical `UploadedFile` (`storage_key` + `id`). Pending and
      # write-confirmed entries never satisfy a historical read redirect.
      def approved_for_coordinates(storage_key:, key:)
        @entries.find do |entry|
          entry.status == APPROVED &&
            entry.source_storage.to_s == storage_key.to_s &&
            entry.key == key
        end
      end

      def approved_for_record(record_ref)
        @entries.find { |entry| entry.status == APPROVED && entry.record_ref == record_ref }
      end

      def pending
        @entries.select { |entry| entry.status == PENDING }
      end

      def by_status(status)
        @entries.select { |entry| entry.status == status }
      end

      def save!(path = @path)
        return unless path

        target = Pathname(path)
        target.dirname.mkpath
        payload = {
          "generated_at" => Time.now.utc.iso8601(3),
          "entries"      => @entries.map(&:to_h),
        }
        target.write(JSON.pretty_generate(payload) + "\n")
        @path = target
      end

      def verify_content!(entry, content)
        actual = Digest::SHA256.hexdigest(content)
        if entry.sha256 && entry.sha256 != actual
          raise MappingContentMismatch,
                "approved mapping #{entry.id} expects #{entry.sha256}, got #{actual}"
        end

        actual
      end

      # One mapping row. All fields are string/keyword tolerant so rows can be
      # built from Ruby hashes or loaded from the JSON artifact.
      class Entry
        ATTRIBUTES = %i[
          id record_ref source_storage key target_storage sha256 size
          status approved_by approved_at proposed_by note observed_at
        ].freeze

        attr_reader(*ATTRIBUTES)

        def initialize(attributes = {})
          ATTRIBUTES.each do |name|
            value = attributes[name] || attributes[name.to_s]
            instance_variable_set(:"@#{name}", value)
          end
          @status ||= PENDING
        end

        def approved?
          @status == APPROVED
        end

        def pending?
          @status == PENDING
        end

        def to_h
          ATTRIBUTES.to_h { |name| [name.to_s, instance_variable_get(:"@#{name}")] }
        end
      end
    end
  end
end
