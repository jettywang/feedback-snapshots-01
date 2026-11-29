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

require 'yaml'
require 'set'

require 'bundler/audit/waiver'

module Bundler
  module Audit
    #
    # Class for storing and validating configuration for running the auditor.
    #
    # Besides plain advisory IDs, `ignore:` entries may be Hashes that record
    # where the permission came from, why it was granted and which runs it
    # covers:
    #
    #     ignore:
    #       - CVE-2020-1234
    #       - id: CVE-2020-1234
    #         source: SEC-1234
    #         purpose: maintainer approval
    #         scope: release
    #         approved: true
    #       - id: CVE-2020-1234
    #         source: local debugging
    #         purpose: reproduce locally
    #         scope: local
    #         approved: false
    #
    # The same advisory ID may appear more than once so that each permission
    # keeps its own source and purpose.
    #
    # @since 0.8.0
    #
    class Configuration
      class InvalidConfigurationError < StandardError
      end

      class FileNotFound < StandardError
      end

      # Keys allowed in a structured `ignore:` entry.
      WAIVER_KEYS = %w[id source purpose scope approved].freeze

      #
      # A constructor method for loading configuration from a YAML file.
      #
      # @param [String] file_path
      #   Path to the YAML file holding the configuration.
      #
      # @raise [FileNotFound]
      #   Will raise a file not found error when the path to the
      #   configuration YAML file does not exist.
      #
      # @raise [InvalidConfigurationError]
      #   Will raise an invalid configuration error indicating what in the
      #   YAML file is invalid for the configuration.
      #
      # @return [Configuration]
      #   A Configuration object containing the config hash loaded from the
      #   file passed.
      #
      def self.load(file_path)
        raise(FileNotFound,"Configuration file '#{file_path}' does not exist") unless File.exist?(file_path)

        doc = YAML.parse(File.new(file_path))

        unless doc.kind_of?(YAML::Nodes::Document)
          raise(InvalidConfigurationError,"Configuration found in '#{file_path}' is not YAML")
        end

        unless doc.root.kind_of?(YAML::Nodes::Mapping)
          raise(InvalidConfigurationError,"Configuration found in '#{file_path}' is not a Hash")
        end

        config = {waivers: []}

        doc.root.children.each_slice(2) do |key,value|
          case key.value
          when 'ignore'
            unless value.is_a?(YAML::Nodes::Sequence)
              raise(InvalidConfigurationError,"'ignore' key found in config file, but is not an Array")
            end

            value.children.each do |node|
              case node
              when YAML::Nodes::Scalar
                config[:waivers] << Waiver.new(
                  id:       node.value,
                  source:   'configuration',
                  purpose:  'ignored in configuration',
                  scope:    :local,
                  approved: false
                )
              when YAML::Nodes::Mapping
                config[:waivers] << parse_waiver(node,file_path)
              else
                raise(InvalidConfigurationError,"'ignore' array in config file contains a non-String")
              end
            end
          end
        end

        new(config)
      end

      #
      # Parses a structured `ignore:` entry.
      #
      # @param [YAML::Nodes::Mapping] node
      #   The YAML mapping node.
      #
      # @param [String] file_path
      #   The configuration file path, used in error messages.
      #
      # @return [Waiver]
      #
      # @raise [InvalidConfigurationError]
      #   The entry was invalid.
      #
      def self.parse_waiver(node,file_path)
        fields = {}

        node.children.each_slice(2) do |key,value|
          unless key.is_a?(YAML::Nodes::Scalar) &&
                 value.is_a?(YAML::Nodes::Scalar)
            raise(InvalidConfigurationError,
                  "'ignore' entry in '#{file_path}' contains a non-Scalar value")
          end

          unless WAIVER_KEYS.include?(key.value)
            raise(InvalidConfigurationError,
                  "unknown key '#{key.value}' in an 'ignore' entry in '#{file_path}'")
          end

          fields[key.value] = value.value
        end

        id = fields['id']

        if id.nil? || id.to_s.empty?
          raise(InvalidConfigurationError,
                "an 'ignore' entry in '#{file_path}' is missing an 'id'")
        end

        approved = case fields['approved']
                   when nil     then false
                   when true, 'true'   then true
                   when false, 'false' then false
                   else
                     raise(InvalidConfigurationError,
                           "the 'approved' key in an 'ignore' entry in '#{file_path}' is not a boolean")
                   end

        begin
          Waiver.new(
            id:       id,
            source:   fields['source'],
            purpose:  fields['purpose'],
            scope:    fields['scope'],
            approved: approved
          )
        rescue ArgumentError => error
          raise(InvalidConfigurationError,error.message)
        end
      end

      private_class_method :parse_waiver

      #
      # The list of advisory IDs to ignore.
      #
      # @return [Set<String>]
      #
      attr_reader :ignore

      #
      # The permission records loaded from the configuration.
      #
      # @return [Array<Waiver>]
      #
      # @since 0.9.4
      #
      attr_reader :waivers

      #
      # Initializes the configuration.
      #
      # @param [Hash] config
      #   The configuration hash.
      #
      # @option config [Array<String>] :ignore
      #   The list of advisory IDs to ignore.
      #
      # @option config [Array<Waiver>] :waivers
      #   Structured permission records.
      #
      def initialize(config={})
        @waivers = Array(config[:waivers])

        Array(config[:ignore]).each do |advisory_id|
          @waivers << Waiver.new(
            id:       advisory_id,
            source:   'configuration',
            purpose:  'ignored in configuration',
            scope:    :local,
            approved: false
          )
        end

        @ignore = Set.new(@waivers.map(&:id))
      end

    end
  end
end
