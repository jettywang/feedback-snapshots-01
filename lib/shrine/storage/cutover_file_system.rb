# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "pathname"
require "time"

class Shrine
  module Storage
    # Generation-2 filesystem storage used as the official cutover target.
    #
    # It keeps the same Shrine storage contract as `Shrine::Storage::FileSystem`
    # (`#upload`, `#open`, `#exists?`, `#url`, `#delete`) but uses a distinct
    # on-disk layout (`<directory>/blobs/<key>`), a distinct URL prefix and an
    # append-only integrity audit (`<directory>/_cutover/audit.jsonl`) that
    # records the SHA-256 and size of every written object.
    #
    # The legacy `Shrine::Storage::FileSystem` remains the approved reader for
    # historical bytes; this storage is only the destination for new writes
    # after the switch.
    class CutoverFileSystem
      IMPLEMENTATION = "cutover_file_system_v2"

      attr_reader :directory, :url_prefix, :permissions, :directory_permissions, :audit_path

      def initialize(directory, url_prefix: "cutover-v2", permissions: 0644, directory_permissions: 0755)
        @directory = Pathname(directory).expand_path
        @blob_root = @directory.join("blobs")
        @url_prefix = url_prefix.sub(%r{\A/+}, "").sub(%r{/+\z}, "")
        @permissions = permissions
        @directory_permissions = directory_permissions
        @audit_path = @directory.join("_cutover", "audit.jsonl")
        @audits = []

        @blob_root.mkpath
        @blob_root.chmod(directory_permissions) if directory_permissions
        @audit_path.dirname.mkpath
      end

      def implementation
        IMPLEMENTATION
      end

      def upload(io, id, **)
        destination = path!(id)
        IO.copy_stream(io, destination)
        destination.chmod(permissions) if permissions

        sha256 = Digest::SHA256.file(destination).hexdigest
        size = destination.size
        record = {
          "at"        => Time.now.utc.iso8601(3),
          "implementation" => IMPLEMENTATION,
          "key"       => id,
          "path"      => destination.to_s,
          "sha256"    => sha256,
          "size"      => size,
        }
        @audits << record
        @audit_path.open("a") { |file| file.puts(JSON.generate(record)) }
        record
      end

      def open(id, **)
        path(id).open(binmode: true, **)
      rescue Errno::ENOENT
        raise Shrine::FileNotFound, "file #{id.inspect} not found on cutover storage"
      end

      def exists?(id)
        path(id).exist?
      end

      def url(id, host: nil, **)
        url = "/#{@url_prefix}/#{id.gsub("\\", "/")}"
        host ? "#{host.sub(%r{/+\z}, "")}#{url}" : url
      end

      def delete(id)
        path(id).delete
      rescue Errno::ENOENT
      end

      def clear!
        @blob_root.children.each(&:rmtree) if @blob_root.exist?
      end

      # Absolute filesystem location of the object key, protected against path
      # traversal outside the blob root.
      def path(id)
        resolved = @blob_root.join(id.gsub("/", File::SEPARATOR)).expand_path
        unless resolved == @blob_root || resolved.to_s.start_with?("#{@blob_root}#{File::SEPARATOR}")
          raise Shrine::Error, "path #{id.inspect} resolves outside of the cutover storage directory"
        end

        resolved
      end

      # Latest integrity audit record for the given key, or `nil` when the
      # object was not written through this instance.
      def audit_for(id)
        @audits.reverse.find { |record| record["key"] == id } ||
          read_audit_log.reverse.find { |record| record["key"] == id }
      end

      def audits
        @audits.dup
      end

      private

      def path!(id)
        destination = path(id)
        FileUtils.mkdir_p(destination.dirname, mode: directory_permissions)
        destination
      end

      def read_audit_log
        return [] unless @audit_path.exist?

        @audit_path.readlines.filter_map do |line|
          JSON.parse(line)
        rescue JSON::ParserError
          nil
        end
      end
    end
  end
end
