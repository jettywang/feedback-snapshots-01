# frozen_string_literal: true

require 'digest'
require 'pathname'
require 'set'

module Listen
  module Integrity
    # Maintains a verified content baseline for a directory watched by a
    # Listen::Listener, so maintenance windows can be told apart when
    # service is restored:
    #
    # * paused  (:backlog)   - the listener is still receiving events, they
    #   are just not delivered yet. The queued backlog is applied exactly
    #   once on resume, so the baseline never confirms the same change twice.
    # * stopped (:unverified) - the listener could not receive anything, so
    #   nothing can be proven about that window. Affected paths stay
    #   "unverified" until a re-verification scan (verify!) reads them again.
    #
    # Only successfully re-verified paths ever update the baseline: a path
    # that cannot be read keeps its previous baseline entry and stays in
    # unverified_paths, while every other path still reports the changes
    # that did happen.
    class Checker
      DEFAULT_FINGERPRINT = lambda do |path|
        "sha256:#{Digest::SHA256.file(path).hexdigest}"
      end

      attr_reader :directory

      # @param directory [String, Pathname] directory to watch and verify
      # @param listener_options [Hash] options forwarded to Listen::Listener
      # @param fingerprint [#call] path -> String, must raise on unreadable
      #   files (defaults to a SHA256 content digest)
      # @yield [modified, added, removed] optional consumer callback, called
      #   with absolute paths in the same format as Listen::Listener
      def initialize(directory, listener_options: {}, fingerprint: DEFAULT_FINGERPRINT, &callback)
        @directory = Pathname.new(directory.to_s).realpath
        @listener_options = listener_options
        @fingerprint = fingerprint
        @callback = callback

        @baseline = {}
        @unverified = Set.new
        @ever_verified = false
        @mutex = Mutex.new

        @listener = nil
      end

      # Starts listening, or resumes/restarts after pause/stop. A stopped
      # listener cannot prove it received anything, so a fresh one is built
      # and the gap stays unverified until verify! completes.
      def start
        @listener = _build_listener if @listener.nil? || @listener.stopped?
        @listener.start
      end

      # Stops delivering callbacks; events keep piling up (:backlog).
      def pause
        @listener&.pause
      end

      # Stops listening entirely; every known path becomes unverified
      # because nothing can be proven about the stopped window.
      def stop
        return unless @listener
        @listener.stop unless @listener.stopped?
        @mutex.synchronize { @unverified.merge(@baseline.keys) }
      end

      # :verified   - baseline covers every known path
      # :backlog    - paused: receiving but not delivering yet
      # :unverified - a window exists where changes cannot be proven
      def status
        unverified = @mutex.synchronize { !@ever_verified || @unverified.any? }
        return :unverified if unverified
        return :unverified if @listener.nil? || @listener.stopped?
        return :backlog if @listener.paused?
        :verified
      end

      # Last approved baseline: relative path => fingerprint.
      def baseline
        @mutex.synchronize { @baseline.dup }
      end

      # Relative paths the baseline cannot currently vouch for.
      def unverified_paths
        @mutex.synchronize { @unverified.to_a.sort }
      end

      # Re-scans the directory and proves which paths the baseline still
      # covers. Unreadable paths keep their old baseline entry and stay
      # unverified; everything else is re-verified and reported.
      #
      # @return [Hash] { modified: [...], added: [...], removed: [...] }
      #   with relative paths, in the same shape as Listen change hashes
      def verify!
        fingerprints, unreadable = _scan_fingerprints
        changes = @mutex.synchronize do
          _commit_verification(fingerprints, unreadable)
        end
        changes.each_value(&:sort!)
        changes
      end

      private

      def _build_listener
        Listen::Listener.new(@directory.to_s, @listener_options) do |modified, added, removed|
          _apply_delivered_changes(modified, added, removed)
        end
      end

      # A delivered event is proof the change was received, so each path
      # that reads successfully is re-verified on the spot. This is what
      # keeps a resumed backlog from being confirmed a second time.
      def _apply_delivered_changes(modified, added, removed)
        @mutex.synchronize do
          (modified + added).each { |absolute| _reverify_delivered(absolute) }
          removed.each { |absolute| _forget_delivered(absolute) }
        end
        @callback&.call(modified, added, removed)
      end

      def _reverify_delivered(absolute)
        relative = _relative(absolute)
        @baseline[relative] = @fingerprint.call(absolute)
        @unverified.delete(relative)
      rescue SystemCallError, IOError
        @unverified << relative
      end

      def _forget_delivered(absolute)
        relative = _relative(absolute)
        @baseline.delete(relative)
        @unverified.delete(relative)
      end

      def _scan_fingerprints
        fingerprints = {}
        unreadable = []
        Dir.glob(@directory.join('**', '*').to_s, ::File::FNM_DOTMATCH).sort.each do |absolute|
          pathname = Pathname.new(absolute)
          next unless pathname.file?
          relative = pathname.relative_path_from(@directory).to_s
          _fingerprint_file(fingerprints, unreadable, relative, absolute)
        end
        [fingerprints, unreadable]
      end

      def _fingerprint_file(fingerprints, unreadable, relative, absolute)
        fingerprints[relative] = @fingerprint.call(absolute)
      rescue SystemCallError, IOError
        unreadable << relative
      end

      def _commit_verification(fingerprints, unreadable)
        changes = { modified: [], added: [], removed: [] }
        fingerprints.each do |relative, fingerprint|
          _reverify_scanned(changes, relative, fingerprint)
        end
        _remove_missing(changes, fingerprints.keys + unreadable)
        @unverified.merge(unreadable)
        @ever_verified = true
        changes
      end

      def _reverify_scanned(changes, relative, fingerprint)
        if !@baseline.key?(relative)
          changes[:added] << relative
        elsif @baseline[relative] != fingerprint
          changes[:modified] << relative
        end
        @baseline[relative] = fingerprint
        @unverified.delete(relative)
      end

      def _remove_missing(changes, present)
        (@baseline.keys - present).each do |relative|
          changes[:removed] << relative
          @baseline.delete(relative)
          @unverified.delete(relative)
        end
      end

      def _relative(absolute)
        Pathname.new(absolute).relative_path_from(@directory).to_s
      end
    end
  end
end
