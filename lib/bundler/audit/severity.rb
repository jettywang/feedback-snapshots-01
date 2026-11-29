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

require 'bundler/audit/assessment'

module Bundler
  module Audit
    #
    # The resolved severity for an advisory.
    #
    # It records both the effective score and the evidence it was selected
    # from, so callers can explain *why* a severity was chosen: either a
    # still-effective manual {Assessment}, or the automatic CVSS score (with
    # its version), or an explicit lack of evidence.
    #
    # @since 0.10.0
    #
    class Severity

      # The source values for a resolved severity.
      #
      # * `:manual` - an effective manual assessment was applied.
      # * `:cvss`   - an automatic CVSS score was used.
      # * `:none`   - no manual assessment, no CVSS score; nothing available.
      SOURCES = [:manual, :cvss, :none]

      # The effective severity label.
      #
      # @return [:none, :low, :medium, :high, :critical, nil]
      attr_reader :level

      # Where the effective severity came from.
      #
      # @return [:manual, :cvss, :none]
      attr_reader :source

      # The CVSS version that was used (`2`, `3`, or `4`), if any.
      #
      # @return [Integer, nil]
      attr_reader :cvss_version

      # The raw CVSS score that was used, if any.
      #
      # @return [Float, nil]
      attr_reader :cvss_score

      # The manual assessment that was applied, if any.
      #
      # @return [Assessment, nil]
      attr_reader :assessment

      # Manual assessments that applied to the advisory but were out of effect.
      #
      # @return [Array<Assessment>]
      #
      # @since 0.10.0
      attr_reader :expired_assessments

      #
      # Initializes the resolved severity.
      #
      # @param [:none, :low, :medium, :high, :critical, nil] level
      #
      # @param [Symbol] source
      #   One of {SOURCES}.
      #
      # @param [Integer, nil] cvss_version
      #
      # @param [Float, nil] cvss_score
      #
      # @param [Assessment, nil] assessment
      #
      # @raise [ArgumentError]
      #   An invalid source was given.
      #
      def initialize(level,source:,cvss_version: nil,cvss_score: nil,assessment: nil)
        unless SOURCES.include?(source)
          raise(ArgumentError,"invalid severity source #{source.inspect}")
        end

        @level        = level
        @source       = source
        @cvss_version = cvss_version
        @cvss_score   = cvss_score
        @assessment   = assessment
        @expired_assessments = []
      end

      #
      # Whether an effective manual assessment was used.
      #
      # @return [Boolean]
      #
      def manual?
        @source == :manual
      end

      #
      # Whether the automatic CVSS score was used.
      #
      # @return [Boolean]
      #
      def cvss?
        @source == :cvss
      end

      #
      # Whether no severity evidence was available.
      #
      # @return [Boolean]
      #
      def missing?
        @source == :none
      end

      #
      # The automatic CVSS score that exists for the advisory, regardless of
      # whether it was used, keyed by CVSS version.
      #
      # @return [Hash{Integer => Float}]
      #
      def available_cvss
        @available_cvss ||= {}
      end

      #
      # Records the automatic CVSS scores the advisory supplied.
      #
      # @param [Hash{Integer => Float}] scores
      #
      # @return [Hash{Integer => Float}]
      #
      # @api private
      #
      def available_cvss=(scores)
        @available_cvss = scores
      end

      #
      # Records manual assessments that applied to the advisory but were not
      # in effect.
      #
      # @param [Array<Assessment>] assessments
      #
      # @return [Array<Assessment>]
      #
      # @api private
      #
      def expired_assessments=(assessments)
        @expired_assessments = assessments
      end

      #
      # The label describing why the severity was selected.
      #
      # @return [String]
      #
      def source_description
        case @source
        when :manual
          details = []
          expires = @assessment&.expires_at
          details << "expires #{format_time(expires)}" if expires
          details << @assessment.source if @assessment&.source

          if details.empty?
            "manual assessment"
          else
            "manual assessment (#{details.join(', ')})"
          end
        when :cvss
          detail = "CVSS v#{@cvss_version} score #{format_score(@cvss_score)}"

          expiry = latest_expired_at

          unless expiry.nil?
            detail += " (manual assessment expired #{format_time(expiry)})"
          end

          detail
        else
          expiry = latest_expired_at

          if expiry.nil?
            "no manual assessment and no CVSS score"
          else
            "none (manual assessment expired #{format_time(expiry)}; no CVSS score)"
          end
        end
      end

      #
      # Converts the resolved severity to a Hash.
      #
      # @return [Hash{Symbol => Object}]
      #
      def to_h
        {
          level:          @level,
          source:         @source,
          cvss_version:   @cvss_version,
          cvss_score:     @cvss_score,
          source_detail:  source_description,
          assessment:     @assessment&.to_h,
          available_cvss: @available_cvss || {},
          expired_assessments: @expired_assessments.map(&:to_h)
        }
      end

      private

      def latest_expired_at
        @expired_assessments.map(&:expires_at).compact.max
      end

      def format_score(score)
        return nil if score.nil?

        format('%.1f',score)
      end

      def format_time(time)
        return nil if time.nil?

        time.strftime('%Y-%m-%d')
      end

    end
  end
end
