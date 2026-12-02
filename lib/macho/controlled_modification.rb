# frozen_string_literal: true

require "digest"
require "fileutils"
require "securerandom"

module MachO
  # An optional, boundary-explicit entry point for modifying universal
  # (multi-architecture / fat) Mach-O artifacts.
  #
  # The ordinary {MachO::FatFile} modifiers (such as
  # {MachO::FatFile#change_install_name}) mutate every slice in memory and
  # report failures only by raising. That is enough for a single-file edit, but
  # migrating an approved dynamic-library location across a shipped universal
  # binary needs a clear success boundary:
  #
  # 1. the approved scope may be restricted to one architecture class
  #    (`:i386`, `:x86_64`, `:ppc`, `:arm64`, ...) or declared as `:all`;
  # 2. every in-scope slice is evaluated against the change and a
  #    {SliceOutcome} is recorded for each, so all failed candidates can be
  #    reviewed instead of stopping at the first error;
  # 3. the modified candidate is staged in a temporary file next to the
  #    destination and published with an atomic rename only when every
  #    in-scope slice succeeds. On any failure the destination is never
  #    replaced: the normal artifact cannot become half-updated, and the
  #    original bytes remain releasable.
  #
  # The existing {FatFile} and {Tools} modification APIs are unchanged; this
  # module is the opt-in controlled counterpart.
  #
  # @example Migrate an approved install name across every slice
  #   result = MachO::ControlledModification.migrate_install_name(
  #     "Universal.dylib",
  #     "old/location.dylib",
  #     "@rpath/approved/location.dylib"
  #   )
  #   if result.committed?
  #     result.landed_archs # => [:i386, :x86_64]
  #   else
  #     result.failed_candidates.each do |candidate|
  #       puts "#{candidate.cputype}: #{candidate.error.class}: #{candidate.error.message}"
  #     end
  #   end
  #
  # @example Approve a single architecture class, then retry the rest later
  #   MachO::ControlledModification.migrate_install_name(
  #     "Universal.dylib", old_name, new_name, :archs => :x86_64
  #   )
  module ControlledModification
    # Outcome of applying one controlled modification to a single slice.
    class SliceOutcome
      # @return [Integer] the slice's index in the fat file (always 0 for a
      #   thin {MachOFile})
      attr_reader :index

      # @return [Symbol, nil] the slice's CPU type symbol, e.g. `:x86_64`
      attr_reader :cputype

      # @return [Symbol, nil] the slice's CPU subtype symbol, e.g. `:x86_64`
      attr_reader :cpusubtype

      # @return [Symbol] the candidate status: `:updated`, `:failed`, or
      #   `:skipped` (outside the approved scope)
      attr_reader :status

      # @return [Array<Hash>] a description of the change applied to the slice
      attr_reader :changes

      # @return [Exception, nil] the error that prevented the change, if any
      attr_reader :error

      # @param index [Integer] see {#index}
      # @param cputype [Symbol, nil] see {#cputype}
      # @param cpusubtype [Symbol, nil] see {#cpusubtype}
      # @param status [Symbol] see {#status}
      # @param changes [Array<Hash>] see {#changes}
      # @param error [Exception, nil] see {#error}
      # @api private
      def initialize(index:, cputype:, cpusubtype:, status:, changes: [], error: nil)
        @index = index
        @cputype = cputype
        @cpusubtype = cpusubtype
        @status = status
        @changes = changes
        @error = error
      end

      # @return [Boolean] whether the change was applied to the staged candidate
      def updated?
        @status == :updated
      end

      # @return [Boolean] whether the slice raised while being modified
      def failed?
        @status == :failed
      end

      # @return [Boolean] whether the slice was outside the approved scope
      def skipped?
        @status == :skipped
      end

      # @return [Class, nil] the class of {#error}, for compact reporting
      def error_class
        @error&.class
      end

      # @return [Hash] a serializable representation of the outcome
      def to_h
        {
          :index => @index,
          :cputype => @cputype,
          :cpusubtype => @cpusubtype,
          :status => @status,
          :changes => @changes,
          :error_class => error_class&.name,
          :error_message => @error&.message,
        }
      end
    end

    # The complete result of a {ControlledModification.run} invocation.
    #
    # A result is always returned (instead of raising) for slice-level
    # failures, so callers can inspect every candidate. Use
    # {#raise_if_failed!} when an exception-style flow is preferred.
    class Result
      # @return [String] the artifact path the modification was started from
      attr_reader :source_path

      # @return [String] the path the published artifact was written to
      #   (defaults to {#source_path} for an atomic in-place replacement)
      attr_reader :output_path

      # @return [Symbol, Array<Symbol>] the normalized approved scope:
      #   `:all` or an array of CPU type symbols
      attr_reader :scope

      # @return [Array<SliceOutcome>] one outcome per slice, in file order
      attr_reader :outcomes

      # @return [Boolean] whether a modified artifact was published
      attr_reader :committed

      # @return [Symbol] why the run ended: `:committed`, `:slice_failures`,
      #   or `:no_in_scope_slices`
      attr_reader :commit_reason

      # @return [String] SHA-256 of the source bytes captured before the run
      attr_reader :source_sha256

      # @return [String, nil] SHA-256 of the published output, when committed
      attr_reader :output_sha256

      # @param source_path [String] see {#source_path}
      # @param output_path [String] see {#output_path}
      # @param scope [Symbol, Array<Symbol>] see {#scope}
      # @param outcomes [Array<SliceOutcome>] see {#outcomes}
      # @param committed [Boolean] see {#committed}
      # @param commit_reason [Symbol] see {#commit_reason}
      # @param source_sha256 [String] see {#source_sha256}
      # @param output_sha256 [String, nil] see {#output_sha256}
      # @api private
      def initialize(source_path:, output_path:, scope:, outcomes:, committed:,
                     commit_reason:, source_sha256:, output_sha256: nil)
        @source_path = source_path
        @output_path = output_path
        @scope = scope
        @outcomes = outcomes
        @committed = committed
        @commit_reason = commit_reason
        @source_sha256 = source_sha256
        @output_sha256 = output_sha256
      end

      # @return [Boolean] whether the controlled modification published a new
      #   artifact at {#output_path}
      def committed?
        @committed
      end

      alias success? committed?

      # @return [Boolean] whether at least one in-scope slice failed
      def failed?
        @outcomes.any?(&:failed?)
      end

      # @return [Array<SliceOutcome>] slices successfully modified in the
      #   staged candidate (these are only on disk when {#committed?} is true)
      def updated_outcomes
        @outcomes.select(&:updated?)
      end

      # @return [Array<SliceOutcome>] the failed candidates the caller can
      #   review and act on
      def failed_candidates
        @outcomes.select(&:failed?)
      end

      # @return [Array<SliceOutcome>] slices outside the approved scope
      def skipped_outcomes
        @outcomes.select(&:skipped?)
      end

      # Architecture classes whose modified bytes are actually present in the
      # published artifact. Returns an empty array unless the run committed,
      # which makes the on-disk boundary explicit after a partial failure.
      # @return [Array<Symbol>] the landed CPU type symbols, in slice order
      def landed_archs
        return [] unless @committed

        updated_outcomes.map(&:cputype)
      end

      # Whether the source artifact still has the exact bytes captured before
      # the run. This is the core "the original artifact is unchanged" check
      # after a failed or redirected run.
      # @return [Boolean]
      def source_unchanged?
        File.file?(@source_path) &&
          Digest::SHA256.file(@source_path).hexdigest == @source_sha256
      rescue StandardError
        false
      end

      # Re-parse the published output to confirm it is a valid Mach-O (or fat
      # Mach-O) after the atomic publish.
      # @return [Boolean]
      def output_valid?
        return false unless @committed && File.file?(@output_path)

        MachO.open(@output_path)
        true
      rescue MachOError
        false
      end

      # Returns `self` when committed; otherwise re-raises the first failed
      # candidate's error, or a {ModificationError} when no candidate failed
      # but nothing was published (e.g. an empty scope).
      # @return [Result] self
      # @raise [Exception] the first slice failure, if any
      def raise_if_failed!
        return self if @committed

        candidate = failed_candidates.first
        raise candidate.error if candidate&.error

        raise MachO::ModificationError,
              "Controlled modification did not publish: #{@commit_reason}"
      end

      # A one-line summary of the success boundary.
      # @return [String]
      def summary
        if @committed
          "committed slices #{landed_archs.inspect} to #{@output_path}"
        else
          candidates = failed_candidates.map do |candidate|
            "#{candidate.cputype}:#{candidate.error_class&.name}"
          end.join(", ")
          "not committed (#{@commit_reason}); failed candidates: " \
            "#{candidates.empty? ? "none" : candidates}"
        end
      end

      # @return [Hash] a serializable report of the run boundary
      def to_h
        {
          :committed => @committed,
          :commit_reason => @commit_reason,
          :source_path => @source_path,
          :output_path => @output_path,
          :scope => @scope,
          :source_sha256 => @source_sha256,
          :output_sha256 => @output_sha256,
          :landed_archs => landed_archs,
          :updated_candidate_archs => updated_outcomes.map(&:cputype),
          :failed_candidates => failed_candidates.map(&:to_h),
          :skipped_archs => skipped_outcomes.map(&:cputype),
          :slices => @outcomes.map(&:to_h),
        }
      end
    end

    # Migrate one approved dynamic-library install name in a Mach-O or
    # universal binary through the controlled boundary.
    #
    # This is the primary entry point for the approved-location migration
    # workflow: every in-scope slice gets
    # {MachO::MachOFile#change_install_name} `old_name` -> `new_name`.
    #
    # @param path [String] the artifact to migrate (a thin or fat Mach-O file)
    # @param old_name [String] the currently embedded, approved old location
    # @param new_name [String] the approved new dynamic-library location
    # @param options [Hash]
    # @option options [Symbol, Array<Symbol>] :archs (:all) the architecture
    #   classes approved for modification: `:all`, a CPU type symbol such as
    #   `:i386`, `:x86_64`, `:ppc` or `:arm64`, or an array of such symbols
    # @option options [String] :destination (nil) publish the result at this
    #   path instead of atomically replacing `path`
    # @return [Result] the per-slice outcomes and commit boundary
    # @raise [ArgumentError] if the names or scope are invalid
    def self.migrate_install_name(path, old_name, new_name, options = {})
      raise ArgumentError, "old_name must be a String" unless old_name.is_a?(String)
      raise ArgumentError, "new_name must be a String" unless new_name.is_a?(String)

      run(
        path,
        options.merge(
          :change_description => {
            :operation => :change_install_name,
            :from => old_name,
            :to => new_name,
          },
        ),
      ) do |slice|
        slice.change_install_name(old_name, new_name)
      end
    end

    # Run a caller-supplied modification over the approved scope with the
    # staging and atomic-publish boundary. The block is called once per
    # in-scope slice with the slice's {MachO::MachOFile}; raising from the
    # block marks that candidate as failed without aborting the other slices.
    #
    # The block should use the existing slice modification APIs
    # ({MachO::MachOFile#change_install_name},
    # {MachO::MachOFile#change_dylib_id}, {MachO::MachOFile#add_rpath}, ...),
    # which keep the artifact internally consistent. Slice byte-length changes
    # (such as ad-hoc signing) are handled by rebuilding the fat layout on
    # commit.
    #
    # @param path [String] the artifact to modify
    # @param options [Hash]
    # @option options [Symbol, Array<Symbol>] :archs (:all) see
    #   {.migrate_install_name}
    # @option options [String] :destination (nil) publish elsewhere
    # @option options [Hash] :change_description (nil) a descriptor recorded
    #   on each successful {SliceOutcome}
    # @yield [MachOFile] each in-scope slice to modify
    # @return [Result]
    # @raise [ArgumentError] if `path` or the scope is invalid, or no block
    #   is given
    def self.run(path, options = {}, &block)
      raise ArgumentError, "a modification block is required" unless block_given?
      raise ArgumentError, "#{path}: no such file" unless path.is_a?(String) && File.file?(path)

      scope = normalize_scope(options.fetch(:archs, :all))
      destination = options.fetch(:destination, path)
      raise ArgumentError, ":destination must be a String" unless destination.is_a?(String)

      source_sha256 = Digest::SHA256.file(path).hexdigest

      # Stage next to the destination so the final publish is an atomic
      # same-filesystem rename.
      staging_path = staging_path_for(destination)

      outcomes = []
      committed = false
      commit_reason = :slice_failures
      output_sha256 = nil
      change_description = options[:change_description]

      begin
        FileUtils.cp(path, staging_path)
        File.chmod(File.stat(path).mode & 0o7777, staging_path)

        artifact = MachO.open(staging_path)
        slices = artifact.is_a?(FatFile) ? artifact.machos : [artifact]

        slices.each_with_index do |slice, index|
          unless scope_matches?(slice, scope)
            outcomes << SliceOutcome.new(
              :index => index,
              :cputype => slice.cputype,
              :cpusubtype => slice.cpusubtype,
              :status => :skipped,
            )
            next
          end

          begin
            block.call(slice)

            outcomes << SliceOutcome.new(
              :index => index,
              :cputype => slice.cputype,
              :cpusubtype => slice.cpusubtype,
              :status => :updated,
              :changes => change_description ? [change_description] : [],
            )
          rescue StandardError => error
            outcomes << SliceOutcome.new(
              :index => index,
              :cputype => slice.cputype,
              :cpusubtype => slice.cpusubtype,
              :status => :failed,
              :error => error,
            )
          end
        end

        failed = outcomes.select(&:failed?)
        updated = outcomes.select(&:updated?)

        if failed.empty? && !updated.empty?
          # Fold the mutated slices back into the fat raw buffer (or, for a
          # thin file, the slice itself already backs the raw data).
          artifact.sync_modified_slices! if artifact.is_a?(FatFile)

          artifact.write(staging_path)

          # Validate the candidate exactly as a caller would after publish.
          MachO.open(staging_path)

          File.rename(staging_path, destination)
          committed = true
          commit_reason = :committed
          output_sha256 = Digest::SHA256.file(destination).hexdigest
        elsif failed.any?
          commit_reason = :slice_failures
        else
          commit_reason = :no_in_scope_slices
        end
      ensure
        File.unlink(staging_path) if File.exist?(staging_path)
      end

      Result.new(
        :source_path => path,
        :output_path => destination,
        :scope => scope,
        :outcomes => outcomes,
        :committed => committed,
        :commit_reason => commit_reason,
        :source_sha256 => source_sha256,
        :output_sha256 => output_sha256,
      )
    end

    # Normalize the approved-scope option into `:all` or an array of CPU type
    # symbols.
    # @param archs [Symbol, Array<Symbol>, nil]
    # @return [Symbol, Array<Symbol>]
    # @raise [ArgumentError] if the scope is malformed or names an unknown
    #   CPU type
    # @api private
    def self.normalize_scope(archs)
      case archs
      when nil, :all
        :all
      when Symbol
        validate_arch_symbol(archs)
        [archs]
      when Array
        raise ArgumentError, ":archs must not be empty" if archs.empty?
        unless archs.all? { |arch| arch.is_a?(Symbol) }
          raise ArgumentError, ":archs must contain only CPU type Symbols"
        end

        archs.each { |arch| validate_arch_symbol(arch) }
        archs.uniq
      else
        raise ArgumentError,
              ":archs must be :all, a CPU type Symbol, or an Array of CPU type Symbols"
      end
    end

    # Validate a CPU type symbol against the library's known CPU types.
    # @param arch [Symbol]
    # @return [void]
    # @raise [ArgumentError] if unknown
    # @api private
    def self.validate_arch_symbol(arch)
      return if Headers::CPU_TYPES.value?(arch)

      known = Headers::CPU_TYPES.values.uniq.sort.map(&:to_s).join(", ")
      raise ArgumentError, "unknown architecture class #{arch.inspect}; known CPU types: #{known}"
    end

    # Whether a slice belongs to the normalized scope.
    # @param slice [MachOFile]
    # @param scope [Symbol, Array<Symbol>]
    # @return [Boolean]
    # @api private
    def self.scope_matches?(slice, scope)
      return true if scope == :all

      scope.include?(slice.cputype)
    end

    # Build a unique staging path in the destination's directory so the final
    # rename is atomic on one filesystem.
    # @param destination [String]
    # @return [String]
    # @api private
    def self.staging_path_for(destination)
      directory = File.dirname(File.expand_path(destination))
      File.join(
        directory,
        ".ruby-macho-controlled-#{Process.pid}-#{SecureRandom.hex(8)}.tmp",
      )
    end
  end
end
