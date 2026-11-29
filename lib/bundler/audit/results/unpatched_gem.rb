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

require 'bundler/audit/results/result'
require 'bundler/audit/assessment'
require 'bundler/audit/severity'

require 'uri'

module Bundler
  module Audit
    module Results
      #
      # Represents a gem version that has known vulnerabilities and needs to be
      # upgraded.
      #
      class UnpatchedGem < Result

        class << self

          #
          # The severity level used for a gem when no manual assessment or
          # CVSS score is available.
          #
          # @return [Symbol]
          #
          # @since 0.10.0
          #
          attr_accessor :default_severity

          #
          # The severity level at or above which a result fails the gate.
          #
          # @return [Symbol]
          #
          # @since 0.10.0
          #
          attr_accessor :severity_threshold

        end

        # By default an unrated vulnerability is treated as `:medium`.
        self.default_severity = :medium

        # By default every finding fails the gate.
        self.severity_threshold = :none

        # The specification of the vulnerable gem.
        #
        # @return [Gem::Specification]
        attr_reader :gem

        # The advisory documenting the vulnerability.
        #
        # @return [Advisory]
        attr_reader :advisory

        # The resolved severity for the advisory.
        #
        # @return [Severity]
        #
        # @since 0.10.0
        attr_reader :severity

        #
        # Initializes the unpatched gem result.
        #
        # @param [Gem::Specification] gem
        #   The specification of the vulnerable gem.
        #
        # @param [Advisory] advisory
        #   The advisory documenting the vulnerability.
        #
        # @param [Severity, nil] severity
        #   The resolved severity. When omitted the automatic CVSS severity
        #   is used.
        #
        def initialize(gem,advisory,severity: nil)
          @gem      = gem
          @advisory = advisory
          @severity = severity || default_severity_for(advisory)
        end

        #
        # Compares the unpatched gem to another result.
        #
        # @param [Result] other
        #
        # @return [Boolean]
        #
        def ==(other)
          self.class == other.class && (
            @gem.name == other.gem.name &&
            @gem.version == other.gem.version &&
            @advisory == other.advisory
          )
        end

        #
        # Converts the unpatched gem result into a String.
        #
        # @return [String]
        #
        def to_s
          @advisory.id
        end

        #
        # The effective severity level of the finding.
        #
        # Falls back to {default_severity} when there is no manual assessment
        # and no CVSS score.
        #
        # @return [:none, :low, :medium, :high, :critical]
        #
        # @since 0.10.0
        #
        def severity_level
          @severity.level || self.class.default_severity
        end

        #
        # Determines whether the finding fails the severity gate.
        #
        # @param [Symbol, nil] threshold
        #   The minimum severity which fails the gate. Defaults to
        #   {severity_threshold}.
        #
        # @return [Boolean]
        #
        # @since 0.10.0
        #
        def fails_gate?(threshold: nil)
          threshold ||= self.class.severity_threshold

          severity_rank(severity_level) >= severity_rank(threshold)
        end

        #
        # Converts the unpatched gem to a Hash.
        #
        # @return [Hash{Symbol => Object}]
        #
        def to_h
          {
            type: :unpatched_gem,
            gem:  {
              name: @gem.name,
              version: @gem.version
            },
            advisory: @advisory.to_h,
            severity: @severity.to_h
          }
        end

        private

        #
        # Derives the automatic severity for an advisory.
        #
        # @param [Advisory] advisory
        #
        # @return [Severity]
        #
        def default_severity_for(advisory)
          if advisory.respond_to?(:severity)
            advisory.severity
          else
            level = advisory.respond_to?(:criticality) ? advisory.criticality : nil
            Severity.new(level, source: (level ? :cvss : :none))
          end
        end

        #
        # Ranks a severity label.
        #
        # @param [Symbol, String] level
        #
        # @return [Integer]
        #
        def severity_rank(level)
          Assessment::SEVERITIES.index(level.to_s.downcase.to_sym) ||
            Assessment::SEVERITIES.index(self.class.default_severity)
        end

      end
    end
  end
end
