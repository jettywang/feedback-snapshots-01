require 'bundler/audit/results'
require 'bundler/audit/version'

require 'time'

module Bundler
  module Audit
    #
    # Represents the result of a scan.
    #
    class Report

      include Enumerable

      # The version of `bundler-audit` which created the report object.
      #
      # @return [String]
      attr_reader :version

      # The time when the report was generated.
      #
      # @return [Time]
      attr_reader :created_at

      # The list of all results.
      #
      # @return [Array<Results::Result>]
      attr_reader :results

      # The insecure sources results.
      #
      # @return [Array<Results::InsecureSources>]
      attr_reader :insecure_sources

      # The unpatched gems results.
      #
      # @return [Array<Results::UnpatchedGems>]
      attr_reader :unpatched_gems

      # The minimum severity which fails the gate.
      #
      # @return [Symbol]
      #
      # @since 0.10.0
      attr_reader :severity_threshold

      #
      # Initializes the report.
      #
      # @param [#each] results
      #
      # @param [Symbol, nil] severity_threshold
      #   The minimum severity which fails the gate. Defaults to
      #   {Results::UnpatchedGem.severity_threshold}.
      #
      def initialize(results=[], severity_threshold: nil)
        @version    = VERSION
        @created_at = Time.now

        @severity_threshold = severity_threshold ||
                              Results::UnpatchedGem.severity_threshold

        @results = []
        @insecure_sources = []
        @unpatched_gems = []

        results.each { |result| self << result }
      end

      #
      # Enumerates over the results.
      #
      # @yield [result]
      #
      # @yieldparam [Results::InsecureSource, Results::UnpatchedGem] result
      #
      # @return [Enumerator]
      #
      def each(&block)
        @results.each(&block)
      end

      #
      # Appends a result to the report.
      #
      # @param [InsecureSource, UnpatchedGem] result
      #
      def <<(result)
        @results << result

        case result
        when Results::InsecureSource
          @insecure_sources << result
        when Results::UnpatchedGem
          @unpatched_gems << result
        end

        return self
      end

      #
      # Determines if there were vulnerabilities found.
      #
      # @return [Boolean]
      #
      def vulnerable?
        !@results.empty?
      end

      #
      # The findings which fail the severity gate.
      #
      # Insecure sources always fail the gate; unpatched gems fail when their
      # effective severity is at or above {#severity_threshold}.
      #
      # @return [Array<Results::Result>]
      #
      # @since 0.10.0
      #
      def gate_results
        @results.select do |result|
          case result
          when Results::InsecureSource
            true
          when Results::UnpatchedGem
            result.fails_gate?(threshold: @severity_threshold)
          else
            true
          end
        end
      end

      #
      # Determines whether the scan passes the severity gate.
      #
      # @return [Boolean]
      #
      # @since 0.10.0
      #
      def gate_passed?
        gate_results.empty?
      end

      #
      # Determines whether the scan fails the severity gate.
      #
      # @return [Boolean]
      #
      # @since 0.10.0
      #
      def gate_failed?
        !gate_passed?
      end

      #
      # @yield [advisory]
      #
      # @yieldparam [Advisory] advisory
      #
      # @return [Enumerator]
      #
      def each_advisory
        return enum_for(__method__) unless block_given?

        @unpatched_gems.each { |result| yield result.advisory }
      end

      #
      # @return [Array<Advisory>]
      #
      def advisories
        @unpatched_gems.map(&:advisory)
      end

      #
      # @yield [gem]
      #
      # @yieldparam [Gem::Specification]
      #
      # @return [Enumerator]
      #
      def each_vulnerable_gem
        return enum_for(__method__) unless block_given?

        @unpatched_gems.each { |result| yield result.gem }
      end

      #
      # @return [Array<Gem::Specification>]
      #
      def vulnerable_gems
        @unpatched_gems.map(&:gem)
      end

      #
      # @return [Hash{Symbol => Object}]
      #
      def to_h
        {
          version:            @version,
          created_at:         @created_at,
          severity_threshold: @severity_threshold,
          gate_passed:        gate_passed?,
          results:            @results.map(&:to_h)
        }
      end

    end
  end
end
