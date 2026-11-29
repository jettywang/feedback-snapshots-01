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

module Bundler
  module Audit
    #
    # A single permission to ignore an advisory.
    #
    # A waiver records where the permission came from ({#source}), why it was
    # granted ({#purpose}), which runs it covers ({#scope}), and whether it has
    # been approved for a formal release gate ({#approved?}).
    #
    # @since 0.9.4
    #
    class Waiver

      # Scopes that a waiver may cover.
      SCOPES = [:local, :release]

      # The advisory identifier covered by the waiver.
      #
      # @return [String]
      attr_reader :id

      # Where the waiver came from (a ticket, an approver, `command line`, ...).
      #
      # @return [String, nil]
      attr_reader :source

      # Why the waiver was granted.
      #
      # @return [String, nil]
      attr_reader :purpose

      # The runs that the waiver covers.
      #
      # @return [:local, :release]
      attr_reader :scope

      # Whether the waiver is approved for the formal gate.
      #
      # @return [Boolean]
      attr_reader :approved

      # Whether the waiver was loaded from configuration or the command line.
      #
      # @return [:config, :command]
      attr_reader :origin

      #
      # Creates a waiver supplied on the command line.
      #
      # @param [String] id
      #   The advisory identifier.
      #
      # @return [Waiver]
      #
      def self.for_command(id)
        new(id:       id,
            source:   'command line',
            purpose:  'ad-hoc scan',
            scope:    :local,
            approved: false,
            origin:   :command)
      end

      #
      # Initializes the waiver.
      #
      # @param [String] id
      #   The advisory identifier.
      #
      # @param [String, nil] source
      #   Where the waiver came from.
      #
      # @param [String, nil] purpose
      #   Why the waiver was granted.
      #
      # @param [:local, :release, nil] scope
      #   The runs that the waiver covers. Defaults to `:release` for approved
      #   waivers and `:local` otherwise.
      #
      # @param [Boolean] approved
      #   Whether the waiver is approved for the formal gate.
      #
      # @param [:config, :command] origin
      #   Whether the waiver came from configuration or the command line.
      #
      # @raise [ArgumentError]
      #   The identifier was empty or the scope was unknown.
      #
      def initialize(id:, source: nil, purpose: nil, scope: nil,
                     approved: false, origin: :config)
        @id = id.to_s

        if @id.empty?
          raise(ArgumentError,"waiver identifier must not be empty")
        end

        @approved = !!approved
        @scope    = (scope || (@approved ? :release : :local)).to_sym

        unless SCOPES.include?(@scope)
          raise(ArgumentError,"unknown waiver scope: #{@scope.inspect}")
        end

        @source = source
        @purpose = purpose
        @origin = origin.to_sym
      end

      #
      # Determines whether the waiver covers the given advisory.
      #
      # @param [Advisory, String] advisory
      #   The advisory or advisory identifier.
      #
      # @return [Boolean]
      #
      def matches?(advisory)
        identifiers = case advisory
                      when String then [advisory]
                      else
                        if advisory.respond_to?(:identifiers)
                          [advisory.id, *advisory.identifiers]
                        elsif advisory.respond_to?(:id)
                          [advisory.id]
                        else
                          [advisory.to_s]
                        end
                      end

        identifiers.include?(@id)
      end

      #
      # Determines whether the waiver is approved for the release gate.
      #
      # @return [Boolean]
      #
      def gate_eligible?
        @approved && @scope == :release
      end

      #
      # Determines whether the waiver is limited to local runs.
      #
      # @return [Boolean]
      #
      def local?
        @scope == :local
      end

      #
      # The priority used when choosing a single waiver for a finding.
      #
      # Invocation-specific command-line waivers take precedence, then
      # local-only waivers for a normal scan, then approved release waivers.
      # The gate filters to approved release waivers before sorting, so it
      # always reports that basis.
      #
      # @return [Integer]
      #
      # @since 0.9.4
      #
      def priority
        if command?          then 0
        elsif local?         then 1
        elsif gate_eligible? then 2
        else                     3
        end
      end

      #
      # Determines whether the waiver came from the command line.
      #
      # @return [Boolean]
      #
      def command?
        @origin == :command
      end

      #
      # Compares two waivers.
      #
      # @param [Object] other
      #
      # @return [Boolean]
      #
      def ==(other)
        other.kind_of?(self.class) &&
          @id      == other.id &&
          @source  == other.source &&
          @purpose == other.purpose &&
          @scope   == other.scope &&
          @approved == other.approved &&
          @origin  == other.origin
      end

      alias eql? ==

      #
      # @return [Integer]
      #
      def hash
        [@id, @source, @purpose, @scope, @approved, @origin].hash
      end

      #
      # Converts the waiver to a Hash.
      #
      # @return [Hash{Symbol => Object}]
      #
      def to_h
        {
          id:       @id,
          source:   @source,
          purpose:  @purpose,
          scope:    @scope,
          approved: @approved,
          origin:   @origin
        }
      end

    end
  end
end
