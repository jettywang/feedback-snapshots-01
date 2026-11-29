#
# Copyright (c) 2013-2026 Hal Brodigan (postmodern.mod3 at gmail.com)
#
# bundler-audit is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# bundler-audit is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with bundler-audit.  If not, see <https://www.gnu.org/licenses/>.
#

require 'bundler/audit/version'

require 'digest'
require 'fileutils'
require 'json'
require 'securerandom'
require 'socket'
require 'time'

module Bundler
  module Audit
    #
    # Binds one audit run to an attempt identity and the exact `Gemfile.lock`
    # that was scanned, and publishes the finished report together with a
    # sidecar manifest that lets a consumer prove which attempt produced it.
    #
    # An attempt moves through the following states:
    #
    # * `started`      - the attempt was opened and bound to the lockfile.
    # * `report_ready` - the report was written completely and verified.
    # * `archivable`   - the report was delivered and the manifest matches it.
    # * `failed`       - the attempt stopped; {#failure} carries the reason.
    #
    # A report is only marked `archivable` after it has been written, flushed,
    # and verified byte-for-byte. A consumer should only accept reports whose
    # manifest is `archivable` and whose recorded digest matches the report
    # content (see {.verify}).
    #
    # @since 0.10.0
    #
    class Attempt
      # Schema version of the manifest written to disk.
      MANIFEST_VERSION = 1

      # Directory (under the release directory) holding per-attempt state.
      ATTEMPTS_DIR = '.attempts'

      # The file name of the report within an attempt directory.
      REPORT_NAME = 'report'

      # The maximum length of an attempt identifier.
      MAX_ID_LENGTH = 128

      #
      # Base class for attempt errors.
      #
      class Error < StandardError
        # A stable, machine readable reason.
        #
        # @return [String]
        attr_reader :reason

        # The stage in which the error happened.
        #
        # @return [String]
        attr_reader :stage

        #
        # Initializes the error.
        #
        # @param [String] message
        # @param [String] reason
        # @param [String] stage
        #
        def initialize(message, reason: 'attempt_error', stage: 'attempt')
          super(message)

          @reason = reason
          @stage  = stage
        end
      end

      #
      # The attempt identifier was missing or malformed.
      #
      class InvalidAttempt < Error
        def initialize(message, reason: 'invalid_attempt_id', stage: 'start')
          super
        end
      end

      #
      # An attempt with the same identifier already exists.
      #
      class DuplicateAttempt < Error
        def initialize(message, reason: 'duplicate_attempt', stage: 'start')
          super
        end
      end

      #
      # A report already exists at the destination.
      #
      class ExistingReport < Error
        def initialize(message, reason: 'existing_report', stage: 'deliver')
          super
        end
      end

      #
      # The lockfile changed after the attempt was started.
      #
      class LockfileMismatch < Error
        def initialize(message, reason: 'lockfile_mismatch', stage: 'report')
          super
        end
      end

      #
      # The result of verifying a delivered report against its manifest.
      #
      class Verification
        # Whether the report matches its manifest.
        #
        # @return [Boolean]
        attr_reader :matched

        # The attempt identifier recorded in the manifest, if readable.
        #
        # @return [String, nil]
        attr_reader :attempt_id

        # The status recorded in the manifest, if readable.
        #
        # @return [String, nil]
        attr_reader :status

        # A stable reason describing the outcome.
        #
        # @return [String]
        attr_reader :reason

        #
        # Initializes the verification result.
        #
        def initialize(matched:, reason:, attempt_id: nil, status: nil)
          @matched    = matched
          @reason     = reason
          @attempt_id = attempt_id
          @status     = status
        end

        #
        # @return [Boolean]
        #
        def matched?
          @matched
        end
      end

      # The release directory receiving the report and manifest.
      #
      # @return [String]
      attr_reader :release_dir

      # The identifier of this attempt.
      #
      # @return [String]
      attr_reader :attempt_id

      # The directory holding this attempt's private state.
      #
      # @return [String]
      attr_reader :dir

      # The `Gemfile.lock` that this attempt is bound to.
      #
      # @return [String]
      attr_reader :lockfile_path

      # The SHA256 digest of the bound `Gemfile.lock`.
      #
      # @return [String]
      attr_reader :lockfile_digest

      # The manifest of this attempt.
      #
      # @return [Hash{String => Object}]
      attr_reader :manifest

      #
      # Starts a new attempt.
      #
      # @param [String] release_dir
      #   The directory that will receive the report and its manifest.
      #
      # @param [String] attempt_id
      #   The identifier of this attempt.
      #
      # @param [String] lockfile_path
      #   The `Gemfile.lock` that the scan reads.
      #
      # @param [String] format
      #   The output format, used to pick the report file extension.
      #
      # @param [String, nil] actor
      #   An optional label describing who requested the attempt.
      #
      # @return [Attempt]
      #
      # @raise [InvalidAttempt]
      #   The attempt identifier was missing or malformed.
      #
      # @raise [DuplicateAttempt]
      #   An attempt with the same identifier already exists.
      #
      def self.start(release_dir:, attempt_id:, lockfile_path:, format: 'text',
                     actor: nil)
        unless valid_id?(attempt_id)
          raise(InvalidAttempt,"invalid attempt id: #{attempt_id.inspect}")
        end

        unless File.file?(lockfile_path)
          raise(InvalidAttempt.new("lockfile not found: #{lockfile_path.inspect}",
                                   reason: 'lockfile_not_found', stage: 'start'))
        end

        release_dir = File.expand_path(release_dir)
        dir         = File.join(release_dir,ATTEMPTS_DIR,attempt_id)

        begin
          ::FileUtils.mkdir_p(File.dirname(dir))
          Dir.mkdir(dir)
        rescue Errno::EEXIST
          raise(DuplicateAttempt,"attempt #{attempt_id.inspect} already exists")
        end

        lockfile_digest = ::Digest::SHA256.file(lockfile_path).hexdigest
        artifact_name   = "report.#{extension_for(format)}"
        now             = Time.now.utc.iso8601

        manifest = {
          'manifest_version' => MANIFEST_VERSION,
          'attempt_id'       => attempt_id,
          'status'           => 'started',
          'release_dir'      => release_dir,
          'artifact'         => {
            'name' => artifact_name,
            'path' => File.join(release_dir,artifact_name)
          },
          'lockfile'         => {
            'path'   => File.expand_path(lockfile_path),
            'sha256' => lockfile_digest,
            'bytes'  => File.size(lockfile_path)
          },
          'execution'        => {
            'pid'            => Process.pid,
            'hostname'       => Socket.gethostname,
            'user'           => ENV['USER'],
            'ruby'           => RUBY_VERSION,
            'bundler_audit'  => VERSION,
            'started_at'     => now,
            'actor'          => actor
          },
          'report'           => nil,
          'failure'          => nil,
          'created_at'       => now,
          'updated_at'       => now
        }

        new(release_dir: release_dir, attempt_id: attempt_id, dir: dir,
            lockfile_path: lockfile_path, lockfile_digest: lockfile_digest,
            manifest: manifest).tap { |attempt| attempt.send(:write_manifest) }
      end

      #
      # Validates an attempt identifier.
      #
      # @param [Object] id
      #
      # @return [Boolean]
      #
      def self.valid_id?(id)
        id.is_a?(String) &&
          id.length.between?(1,MAX_ID_LENGTH) &&
          id.match?(/\A[A-Za-z0-9][A-Za-z0-9._-]*\z/)
      end

      #
      # Verifies a delivered report against its sidecar manifest.
      #
      # The caller should treat a report as belonging to a given attempt only
      # when {Verification#matched?} is `true`, and, when in doubt about which
      # attempt was expected, pass `expected_attempt_id`.
      #
      # @param [String] artifact_path
      #   The path to the delivered report.
      #
      # @param [String, nil] expected_attempt_id
      #   The attempt the caller expects the report to belong to.
      #
      # @return [Verification]
      #
      def self.verify(artifact_path, expected_attempt_id: nil)
        artifact_path = File.expand_path(artifact_path)

        unless File.file?(artifact_path)
          return Verification.new(matched: false, reason: 'report_missing')
        end

        manifest_path = manifest_path_for(artifact_path)

        unless File.file?(manifest_path)
          return Verification.new(matched: false, reason: 'manifest_missing')
        end

        begin
          manifest = JSON.parse(File.read(manifest_path))
        rescue JSON::ParserError
          return Verification.new(matched: false, reason: 'manifest_invalid')
        end

        unless manifest.is_a?(Hash)
          return Verification.new(matched: false, reason: 'manifest_invalid')
        end

        attempt_id = manifest['attempt_id']
        status     = manifest['status']

        unless status == 'archivable'
          return Verification.new(matched: false, reason: 'status_not_archivable',
                                 attempt_id: attempt_id, status: status)
        end

        expected_digest = manifest.dig('report','sha256')

        unless expected_digest
          return Verification.new(matched: false, reason: 'report_digest_missing',
                                 attempt_id: attempt_id, status: status)
        end

        actual_digest = ::Digest::SHA256.file(artifact_path).hexdigest

        unless actual_digest == expected_digest
          return Verification.new(matched: false, reason: 'report_digest_mismatch',
                                 attempt_id: attempt_id, status: status)
        end

        if expected_attempt_id && attempt_id != expected_attempt_id
          return Verification.new(matched: false, reason: 'attempt_mismatch',
                                 attempt_id: attempt_id, status: status)
        end

        Verification.new(matched: true, reason: 'ok',
                         attempt_id: attempt_id, status: status)
      end

      #
      # The sidecar manifest path for a delivered report.
      #
      # @param [String] artifact_path
      #
      # @return [String]
      #
      def self.manifest_path_for(artifact_path)
        "#{artifact_path}.manifest.json"
      end

      #
      # Maps a format name to a report file extension.
      #
      # @param [String, Symbol] format
      #
      # @return [String]
      #
      def self.extension_for(format)
        case format.to_s
        when 'json'  then 'json'
        when 'junit' then 'xml'
        when 'text'  then 'txt'
        else              'out'
        end
      end

      #
      # Initializes an attempt.
      #
      def initialize(release_dir:, attempt_id:, dir:, lockfile_path:,
                     lockfile_digest:, manifest:)
        @release_dir     = release_dir
        @attempt_id      = attempt_id
        @dir             = dir
        @lockfile_path   = File.expand_path(lockfile_path)
        @lockfile_digest = lockfile_digest
        @manifest        = manifest
      end

      #
      # The report path within the attempt directory.
      #
      # @return [String]
      #
      def report_path
        File.join(@dir,REPORT_NAME)
      end

      #
      # The delivered report path.
      #
      # @return [String]
      #
      def artifact_path
        @manifest.dig('artifact','path')
      end

      #
      # The delivered sidecar manifest path.
      #
      # @return [String]
      #
      def artifact_manifest_path
        self.class.manifest_path_for(artifact_path)
      end

      #
      # The current status of the attempt.
      #
      # @return [String]
      #
      def status
        @manifest['status']
      end

      #
      # @return [Boolean]
      #
      def archivable?
        status == 'archivable'
      end

      #
      # Writes the report into the attempt directory.
      #
      # The block receives an `IO` to write to. The report is only marked
      # `report_ready` after it has been flushed, fsynced, and its digest has
      # been recorded.
      #
      # @yield [io]
      #
      # @return [self]
      #
      # @raise [Error]
      #   The attempt is not in the `started` state.
      #
      # @raise [LockfileMismatch]
      #   The bound lockfile changed since the attempt started.
      #
      # @raise [ExistingReport]
      #   A report already exists within this attempt.
      #
      def record_report
        unless status == 'started'
          raise(Error.new("attempt #{@attempt_id.inspect} is #{status}, not started",
                          reason: 'invalid_state', stage: 'report'))
        end

        Dir.mkdir(@dir) unless File.directory?(@dir)

        tmp_path = File.join(@dir,".#{REPORT_NAME}.tmp.#{SecureRandom.hex(8)}")

        begin
          File.open(tmp_path, File::WRONLY|File::CREAT|File::EXCL, 0644) do |io|
            yield io

            io.flush
            io.fsync
          end
        rescue SystemCallError, IOError => error
          File.unlink(tmp_path) if File.exist?(tmp_path)

          error = Error.new("failed to write report: #{error.message}",
                            reason: 'report_write_failed', stage: 'report')
          record_failure(error)

          raise(error)
        rescue Exception
          File.unlink(tmp_path) if File.exist?(tmp_path)
          raise
        end

        verify_lockfile!

        digest = ::Digest::SHA256.file(tmp_path).hexdigest
        bytes  = File.size(tmp_path)

        begin
          File.link(tmp_path,report_path)
        rescue Errno::EEXIST
          raise(ExistingReport.new("report already exists for attempt #{@attempt_id.inspect}",
                                   reason: 'report_exists', stage: 'report'))
        ensure
          File.unlink(tmp_path) if File.exist?(tmp_path)
        end

        @manifest['report'] = {
          'name'         => REPORT_NAME,
          'path'         => report_path,
          'sha256'       => digest,
          'bytes'        => bytes,
          'delivered_at' => nil
        }
        transition!('report_ready')

        return self
      end

      #
      # Publishes the report into the release directory.
      #
      # The report is copied into place with an exclusive hard link so an
      # existing report is never overwritten, and the sidecar manifest is only
      # written after the published bytes have been verified.
      #
      # @return [self]
      #
      # @raise [Error]
      #   The attempt is not in the `report_ready` state.
      #
      # @raise [ExistingReport]
      #   A different report already occupies the release path.
      #
      def deliver!
        if archivable?
          return verify_delivery!
        end

        unless status == 'report_ready'
          raise(Error.new("attempt #{@attempt_id.inspect} is #{status}, not ready to deliver",
                          reason: 'invalid_state', stage: 'deliver'))
        end

        unless File.file?(report_path)
          raise(Error.new("report file is missing: #{report_path.inspect}",
                          reason: 'report_missing', stage: 'deliver'))
        end

        expected_digest = @manifest.dig('report','sha256')

        unless ::Digest::SHA256.file(report_path).hexdigest == expected_digest
          raise(Error.new("report file changed: #{report_path.inspect}",
                          reason: 'report_digest_mismatch', stage: 'deliver'))
        end

        if File.exist?(artifact_path) || File.exist?(artifact_manifest_path)
          existing = self.class.verify(artifact_path,
                                       expected_attempt_id: @attempt_id)

          unless existing.matched?
            raise(ExistingReport.new(
              "report already exists at #{artifact_path.inspect} " \
              "(#{existing.reason})",
              reason: 'existing_report', stage: 'deliver'
            ))
          end

          return mark_archivable!
        end

        publish!(expected_digest)

        return self
      end

      #
      # Marks the attempt as failed without touching any delivered report.
      #
      # @param [String] reason
      # @param [String] message
      # @param [String] stage
      #
      # @return [self]
      #
      def fail!(reason:, message:, stage: 'attempt')
        if archivable?
          raise(Error.new("attempt #{@attempt_id.inspect} is already archivable",
                          reason: 'invalid_state', stage: stage))
        end

        record_failure(Error.new(message,
                                 reason: reason, stage: stage))

        return self
      end

      protected

      #
      # Persists a failure on the attempt manifest.
      #
      # @param [Error] error
      #
      def record_failure(error)
        @manifest['status']  = 'failed'
        @manifest['failure'] = {
          'stage'   => error.stage,
          'reason'  => error.reason,
          'message' => error.message
        }
        touch_manifest!
      end

      #
      # Confirms an already archivable attempt still matches its report.
      #
      def verify_delivery!
        result = self.class.verify(artifact_path, expected_attempt_id: @attempt_id)

        unless result.matched?
          raise(Error.new(
            "archivable attempt #{@attempt_id.inspect} no longer matches its report " \
            "(#{result.reason})",
            reason: result.reason, stage: 'deliver'
          ))
        end

        return self
      end

      #
      # Verifies the bound lockfile is unchanged.
      #
      def verify_lockfile!
        current = if File.file?(@lockfile_path)
                    ::Digest::SHA256.file(@lockfile_path).hexdigest
                  end

        unless current == @lockfile_digest
          raise(LockfileMismatch,
                "lockfile changed since attempt started: #{@lockfile_path.inspect}")
        end
      end

      #
      # Publishes the report and its manifest.
      #
      def publish!(expected_digest)
        tmp_path = File.join(@release_dir,
                             ".#{@manifest.dig('artifact','name')}.tmp.#{SecureRandom.hex(8)}")

        File.open(tmp_path, File::WRONLY|File::CREAT|File::EXCL, 0644) do |out|
          File.open(report_path,'rb') do |input|
            IO.copy_stream(input,out)
          end

          out.flush
          out.fsync
        end

        begin
          File.link(tmp_path,artifact_path)
        rescue Errno::EEXIST
          raise(ExistingReport.new(
            "report already exists at #{artifact_path.inspect}",
            reason: 'existing_report', stage: 'deliver'
          ))
        ensure
          File.unlink(tmp_path) if File.exist?(tmp_path)
        end

        actual_digest = ::Digest::SHA256.file(artifact_path).hexdigest

        unless actual_digest == expected_digest
          mark_failed_manifest_write!('report_digest_mismatch',
                                      'published report digest does not match')
        end

        @manifest['report']['delivered_at'] = Time.now.utc.iso8601
        @manifest['report']['delivered_path'] = artifact_path
        @manifest['status'] = 'archivable'
        touch_manifest!

        begin
          write_manifest_copy!(artifact_manifest_path)
        rescue SystemCallError, IOError => error
          @manifest['status'] = 'report_ready'
          touch_manifest!

          raise(Error.new(
            "failed to write report manifest: #{error.message}",
            reason: 'manifest_write_failed', stage: 'deliver'
          ))
        end
      rescue ExistingReport
        raise
      rescue SystemCallError, IOError => error
        mark_failed_manifest_write!('publish_failed', error.message)
      end

      #
      # Records a failure that happened while publishing.
      #
      def mark_failed_manifest_write!(reason,message)
        error = Error.new(message, reason: reason, stage: 'deliver')

        record_failure(error)

        raise(error)
      end

      #
      # Marks the attempt as archivable after an idempotent delivery.
      #
      def mark_archivable!
        @manifest['status'] = 'archivable'
        touch_manifest!

        return self
      end

      #
      # Transitions the attempt to a new status.
      #
      def transition!(new_status)
        @manifest['status'] = new_status
        touch_manifest!
      end

      #
      # Updates the timestamp and persists the attempt manifest.
      #
      def touch_manifest!
        @manifest['updated_at'] = Time.now.utc.iso8601
        write_manifest
      end

      #
      # Writes the attempt manifest atomically.
      #
      def write_manifest
        write_manifest_copy!(File.join(@dir,'attempt.json'))
      end

      #
      # Writes a JSON manifest atomically.
      #
      def write_manifest_copy!(path)
        tmp_path = "#{path}.tmp.#{SecureRandom.hex(8)}"

        File.open(tmp_path, File::WRONLY|File::CREAT|File::EXCL, 0644) do |io|
          io.write(JSON.pretty_generate(@manifest))
          io.write("\n")
          io.flush
          io.fsync
        end

        File.rename(tmp_path,path)
      ensure
        File.unlink(tmp_path) if tmp_path && File.exist?(tmp_path)
      end
    end
  end
end
