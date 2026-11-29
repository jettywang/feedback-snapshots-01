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
require 'bundler/audit/assessment'

module Bundler
  module Audit
    #
    # Class for storing and validating configuration for running the auditor.
    #
    # @since 0.8.0
    #
    class Configuration
      class InvalidConfigurationError < StandardError
      end

      class FileNotFound < StandardError
      end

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

        config = {}

        doc.root.children.each_slice(2) do |key,value|
          case key.value
          when 'ignore'
            unless value.is_a?(YAML::Nodes::Sequence)
              raise(InvalidConfigurationError,"'ignore' key found in config file, but is not an Array")
            end

            unless value.children.all? { |node| node.is_a?(YAML::Nodes::Scalar) }
              raise(InvalidConfigurationError,"'ignore' array in config file contains a non-String")
            end

            config[:ignore] = value.children.map(&:value)
          when 'assessments'
            unless value.is_a?(YAML::Nodes::Sequence)
              raise(InvalidConfigurationError,"'assessments' key found in config file, but is not an Array")
            end

            config[:assessments] = value.to_ruby
          end
        end

        new(config)
      end

      # Keys allowed within a single assessment entry.
      ASSESSMENT_KEYS = %w[advisory severity assessed_at expires_at source].freeze

      #
      # The list of advisory IDs to ignore.
      #
      # @return [Set<String>]
      #
      attr_reader :ignore

      #
      # The list of manual severity assessments.
      #
      # @return [Array<Assessment>]
      #
      # @since 0.10.0
      #
      attr_reader :assessments

      #
      # Initializes the configuration.
      #
      # @param [Hash] config
      #   The configuration hash.
      #
      # @option config [Array<String>] :ignore
      #   The list of advisory IDs to ignore.
      #
      # @option config [Array<Hash>, Array<Assessment>] :assessments
      #   The manual severity assessments.
      #
      # @raise [InvalidConfigurationError]
      #   An assessment entry was invalid.
      #
      def initialize(config={})
        @ignore      = Set.new(config[:ignore])
        @assessments = Array(config[:assessments]).map do |entry|
                         build_assessment(entry)
                       end
      end

      #
      # Finds the assessments bound to an advisory.
      #
      # @param [Advisory, String] advisory
      #
      # @return [Array<Assessment>]
      #
      # @since 0.10.0
      #
      def assessments_for(advisory)
        @assessments.select { |assessment| assessment.applies_to?(advisory) }
      end

      private

      #
      # Builds an {Assessment} from a configuration entry.
      #
      # @param [Assessment, Hash] entry
      #
      # @return [Assessment]
      #
      # @raise [InvalidConfigurationError]
      #
      def build_assessment(entry)
        return entry if entry.kind_of?(Assessment)

        unless entry.kind_of?(Hash)
          raise(InvalidConfigurationError,"each assessment must be a Hash")
        end

        entry = entry.transform_keys(&:to_s)

        unknown = entry.keys - ASSESSMENT_KEYS

        unless unknown.empty?
          raise(InvalidConfigurationError,
                "assessment contains unknown key(s): #{unknown.join(', ')}")
        end

        unless entry.key?('advisory')
          raise(InvalidConfigurationError,"assessment is missing 'advisory'")
        end

        unless entry.key?('severity')
          raise(InvalidConfigurationError,"assessment for #{entry['advisory']} is missing 'severity'")
        end

        Assessment.new(
          entry['advisory'],
          entry['severity'],
          assessed_at: entry['assessed_at'],
          expires_at:  entry['expires_at'],
          source:      entry['source']
        )
      rescue ArgumentError => error
        raise(InvalidConfigurationError,error.message)
      end

    end
  end
end
