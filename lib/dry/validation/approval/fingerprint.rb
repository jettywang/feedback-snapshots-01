# frozen_string_literal: true

require "digest"

module Dry
  module Validation
    module Approval
      # Builds stable digests for validation functions
      #
      # Fingerprints cover the block source location, the block parameters,
      # the compiled block code, simple values captured by the block closure,
      # and the class defining the function. This is enough to notice a
      # changed macro body or a changed captured value without requiring
      # source file access.
      #
      # @note The compiled code is read through `RubyVM::InstructionSequence`,
      #   which is MRI-specific. On other Ruby implementations fingerprints
      #   fall back to the source location and closure values.
      #
      # @api private
      module Fingerprint
        module_function

        # Return the digest for a function block
        #
        # @param [Proc] block
        # @param [Class, Module, nil] owner
        #
        # @return [String]
        #
        # @api private
        def call(block, owner: nil)
          return digest(owner: class_name(owner), block: nil) if block.nil?

          location = block.source_location
          return digest(owner: class_name(owner), block: "unknown") if location.nil?

          payload = {
            owner: class_name(owner),
            source: source_name(block.source_location),
            params: block.parameters.map { |kind, name| [kind, name&.to_s] },
            code: code_signature(block),
            capture: capture_signature(block)
          }

          digest(**payload)
        end

        # Return a digest of the provided payload
        #
        # @return [String]
        #
        # @api private
        def digest(**payload)
          Digest::SHA256.hexdigest(payload.inspect)
        end

        # Return a serializable representation of a value
        #
        # @return [Object]
        #
        # @api private
        def stable_value(value)
          case value
          when ::Symbol, ::String, ::Integer, ::Float, ::Rational, ::Complex,
               ::TrueClass, ::FalseClass, ::NilClass
            [value.class.name, value.to_s]
          when ::Range
            ["Range", stable_value(value.begin), stable_value(value.end)]
          when ::Regexp
            ["Regexp", value.source, value.options]
          when ::Array
            ["Array", value.map { |item| stable_value(item) }]
          when ::Hash
            ["Hash", value.map { |key, val| [stable_value(key), stable_value(val)] }]
          else
            [class_name(value.class)]
          end
        end

        # @api private
        def capture_signature(block)
          binding = block.binding
          return [] if binding.nil?

          referenced_outer_locals(block).filter_map { |name|
            next unless binding.local_variables.include?(name)

            [name.to_s, stable_value(binding.local_variable_get(name))]
          }.sort_by(&:first)
        rescue ::StandardError
          []
        end

        # Return the names of outer-scope locals referenced by a block
        #
        # @api private
        def referenced_outer_locals(block)
          return [] unless defined?(::RubyVM::InstructionSequence)

          iseq = ::RubyVM::InstructionSequence.of(block)
          return [] if iseq.nil?

          iseq.disasm.lines.filter_map { |line|
            if (match = line.match(/\bgetlocal_WC_(\d+)\s+(\w+)@/))
              match[2].to_sym if match[1].to_i.positive?
            elsif (match = line.match(/\bgetlocal\s+(\w+)@\d+,\s*(\d+)/))
              match[1].to_sym if match[2].to_i.positive?
            end
          }.uniq
        rescue ::StandardError
          []
        end

        # @api private
        def code_signature(block)
          return [] unless defined?(::RubyVM::InstructionSequence)

          iseq = ::RubyVM::InstructionSequence.of(block)
          return [] if iseq.nil?

          header = iseq.to_a[4]
          {
            code_location: header[:code_location],
            arg_size: header[:arg_size],
            local_size: header[:local_size],
            bytecode: iseq.disasm.lines.drop(1).join
          }
        rescue ::StandardError
          []
        end

        # @api private
        def class_name(object)
          object.nil? ? nil : object.name
        end

        # @api private
        def source_name(location)
          return if location.nil?

          [File.basename(location[0]), location[1]]
        end
      end
    end
  end
end
