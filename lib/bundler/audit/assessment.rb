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

require 'date'
require 'time'

module Bundler
  module Audit
    #
    # Represents a manual severity assessment supplied by a remediation
    # team for a specific advisory.
    #
    # An assessment is bound to an advisory identity ({#advisory}) and is
    # only honored while it is in effect. Once its {#expires_at} has passed
    # it is no longer applied and the scanner falls back to the automatic
    # CVSS-derived severity.
    #
    # @since 0.10.0
    #
    class Assessment

      # The severity labels, ordered from least to most severe.
      SEVERITIES = [:none, :low, :medium, :high, :critical]

      # Advisory identifiers which may be used to bind an assessment.
      IDENTIFIER_PATTERN = /\A(?:CVE|GHSA|OSVDB)-[0-9A-Za-z-]+\z/

      # The advisory identity this assessment applies to.
      #
      # @return [String]
      attr_reader :advisory

      # The manually assigned severity.
      #
      # @return [:none, :low, :medium, :high, :critical]
      attr_reader :severity

      # When the assessment was made.
      #
      # @return [Date, Time, nil]
      attr_reader :assessed_at

      # When the assessment stops being effective.
      #
      # @return [Date, Time, nil]
      attr_reader :expires_at

      # Who produced the assessment.
      #
      # @return [String, nil]
      attr_reader :source

      #
      # Initializes the assessment.
      #
      # @param [String] advisory
      #   The advisory identifier (CVE/GHSA/OSVDB).
      #
      # @param [Symbol, String] severity
      #   The manually assigned severity.
      #
      # @param [Date, Time, nil] assessed_at
      #   When the assessment was made.
      #
      # @param [Date, Time, nil] expires_at
      #   When the assessment stops being effective.
      #
      # @param [String, nil] source
      #   Who produced the assessment.
      #
      # @raise [ArgumentError]
      #   The advisory, severity, or validity window was invalid.
      #
      def initialize(advisory,severity, assessed_at: nil, expires_at: nil,
                                        source: nil)
        @advisory   = normalize_advisory(advisory)
        @severity   = normalize_severity(severity)
        @assessed_at = normalize_time(assessed_at)
        @expires_at  = normalize_time(expires_at)
        @source      = source&.to_s

        # Date-only bounds are interpreted at day granularity, which is both
        # intuitive and independent of the timezone the YAML was parsed in.
        @assessed_date_only = date_only?(assessed_at)
        @expires_date_only  = date_only?(expires_at)

        if @assessed_at && @expires_at && @expires_at < @assessed_at
          raise(ArgumentError,
                "assessment for #{@advisory} expires before it was assessed")
        end
      end

      #
      # Determines whether the assessment is still in effect at the given time.
      #
      # An assessment only takes effect from its {#assessed_at} (if any) and
      # remains effective through its {#expires_at} (if any). An assessment
      # without an {#expires_at} never expires. A date-only `expires_at` is
      # effective through the end of that day.
      #
      # @param [Date, Time] now
      #   The reference time.
      #
      # @return [Boolean]
      #
      def valid_at?(now=Time.now)
        now = normalize_time(now)

        if @assessed_at
          too_early = @assessed_date_only ? now.to_date < @assessed_at.to_date
                                          : now < @assessed_at
          return false if too_early
        end

        return true if @expires_at.nil?

        if @expires_date_only
          now.to_date <= @expires_at.to_date
        else
          now <= @expires_at
        end
      end

      #
      # Determines whether the assessment has expired at the given time.
      #
      # @param [Date, Time] now
      #   The reference time.
      #
      # @return [Boolean]
      #
      def expired_at?(now=Time.now)
        !valid_at?(now)
      end

      #
      # Determines whether the assessment is bound to the given advisory.
      #
      # @param [Advisory, String] advisory
      #   The advisory or advisory identifier.
      #
      # @return [Boolean]
      #
      def applies_to?(advisory)
        identifiers = if advisory.respond_to?(:identifiers)
                        advisory.identifiers + [advisory.id]
                      else
                        [advisory.to_s]
                      end

        identifiers.include?(@advisory)
      end

      #
      # Converts the assessment to a Hash.
      #
      # @return [Hash{Symbol => Object}]
      #
      def to_h
        {
          advisory:   @advisory,
          severity:   @severity,
          assessed_at: @assessed_at,
          expires_at:  @expires_at,
          source:      @source
        }
      end

      private

      #
      # Normalizes and validates an advisory identifier.
      #
      def normalize_advisory(advisory)
        advisory = advisory.to_s.strip

        unless IDENTIFIER_PATTERN.match?(advisory)
          raise(ArgumentError,"invalid advisory identifier #{advisory.inspect}")
        end

        return advisory
      end

      #
      # Normalizes and validates a severity label.
      #
      def normalize_severity(severity)
        severity = severity.to_s.downcase.to_sym

        unless SEVERITIES.include?(severity)
          raise(ArgumentError,"invalid severity #{severity.inspect}")
        end

        return severity
      end

      #
      # Normalizes a date or timestamp.
      #
      def normalize_time(value)
        case value
        when nil      then nil
        when Time     then value
        when DateTime then value.to_time
        when Date     then value.to_time
        when String
          begin
            Time.parse(value)
          rescue ArgumentError
            raise(ArgumentError,"invalid timestamp #{value.inspect}")
          end
        else
          raise(ArgumentError,"invalid timestamp #{value.inspect}")
        end
      end

      #
      # Determines whether a value carried only a date (no time of day).
      #
      # @param [Date, Time, nil] value
      #
      # @return [Boolean]
      #
      def date_only?(value)
        value.kind_of?(Date) && !value.kind_of?(DateTime) && !value.kind_of?(Time)
      end

    end
  end
end
