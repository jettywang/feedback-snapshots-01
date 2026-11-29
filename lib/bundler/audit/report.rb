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

      # Whether the report was generated for the formal release gate.
      #
      # @return [Boolean]
      #
      # @since 0.9.4
      attr_reader :gate

      # The waivers that suppressed findings, in the order they were applied.
      #
      # @return [Array<Waiver>]
      #
      # @since 0.9.4
      attr_reader :waivers

      # The suppressed findings and the waivers that covered them.
      #
      # @return [Array<Hash>]
      #
      # @since 0.9.4
      attr_reader :ignored

      #
      # Initializes the report.
      #
      # @param [#each] results
      #
      # @param [Boolean] gate
      #   Whether this report is for the formal release gate.
      #
      def initialize(results=[],gate: false)
        @version    = VERSION
        @created_at = Time.now
        @gate       = gate

        @results = []
        @insecure_sources = []
        @unpatched_gems = []
        @waivers = []
        @ignored = []

        results.each { |result| self << result }
      end

      #
      # Records that a finding was suppressed by one or more waivers.
      #
      # @param [Gem::Specification] gem
      #   The gem that was found.
      #
      # @param [Advisory] advisory
      #   The advisory that was suppressed.
      #
      # @param [Array<Waiver>] waivers
      #   The waivers that cover the advisory.
      #
      # @return [self]
      #
      # @since 0.9.4
      #
      def record_waiver(gem,advisory,waivers)
        waivers = waivers.sort_by(&:priority)

        @ignored << {gem: gem.name, version: gem.version.to_s,
                     advisory: advisory.id, waivers: waivers,
                     selected: waivers.first}
        @waivers.concat(waivers)

        return self
      end

      #
      # The waivers chosen as the basis for suppressing each finding.
      #
      # @return [Array<Waiver>]
      #
      # @since 0.9.4
      #
      def selected_waivers
        @ignored.map { |entry| entry[:selected] }.compact
      end

      #
      # The waivers that cover the given advisory.
      #
      # @param [Advisory, String] advisory
      #   The advisory or advisory ID.
      #
      # @return [Array<Waiver>]
      #
      # @since 0.9.4
      #
      def waivers_for(advisory)
        @waivers.select { |waiver| waiver.matches?(advisory) }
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
          version:    @version,
          created_at: @created_at,
          gate:       @gate,
          results:    @results.map(&:to_h),
          waivers:    @waivers.map(&:to_h),
          ignored:    @ignored.map { |entry|
            {
              gem:      entry[:gem],
              version:  entry[:version],
              advisory: entry[:advisory],
              waivers:  entry[:waivers].map(&:to_h),
              selected: entry[:selected] && entry[:selected].to_h
            }
          }
        }
      end

    end
  end
end
