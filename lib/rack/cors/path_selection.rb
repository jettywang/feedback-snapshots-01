# frozen_string_literal: true

module Rack
  class Cors
    # The single, shared fact about which actual resource a request addresses.
    #
    # Rack::Cors builds one of these per request and exposes it in the request
    # environment. A request guard builds its own with PathSelection.for(env)
    # and compares the two before trusting or sharing a decision.
    #
    # The selection keeps two related paths:
    #
    # * +path+ is the actual, mount-qualified path: the normalized SCRIPT_NAME
    #   joined with the cleaned PATH_INFO. This is what middleware layers compare
    #   so two of them cannot quietly select different resources when the same
    #   relative path lands under different mounts.
    # * +match_path+ is the mount-relative path existing resource declarations
    #   have always been matched against (PATH_INFO, cleaned). Declarations under
    #   a mount therefore keep working unchanged, and unmounted routes (empty
    #   SCRIPT_NAME) use PATH_INFO directly.
    class PathSelection
      attr_reader :script_name, :path_info, :path, :match_path
      attr_accessor :resource

      def initialize(script_name:, path_info:, path:, match_path: nil, resource: nil, valid: true)
        @script_name = script_name.to_s
        @path_info = path_info.to_s
        @path = path
        @match_path = match_path || path_info
        @resource = resource
        @valid = valid
      end

      # Builds a selection from a Rack env. The optional block resolves the
      # resource using the caller's own rules; it receives the selection and may
      # use either +match_path+ (existing rules) or +path+ (actual resource).
      def self.for(env, &resolver)
        PathSelector.select(env, &resolver)
      end

      def self.invalid(script_name: nil, path_info: nil)
        new(script_name: script_name, path_info: path_info, path: nil, match_path: nil, valid: false)
      end

      def valid?
        @valid
      end

      def mounted?
        !script_name.empty?
      end

      def matched?
        !resource.nil?
      end

      # Two selections address the same actual resource only when they agree on
      # the full mounted path. This check must pass before one middleware adopts
      # a decision made by the other, regardless of its position in the stack.
      def same_actual_resource?(other)
        return false unless other.is_a?(PathSelection)
        return false unless valid? && other.valid?

        path == other.path
      end
      alias actual_path path

      def resource_path
        resource && resource.path
      end

      def resource_description
        return 'none' unless resource

        path = resource_path
        path.respond_to?(:source) ? path.source.inspect : path.inspect
      end

      def to_h
        {
          script_name: script_name,
          path_info: path_info,
          path: path,
          match_path: match_path,
          resource: resource_path,
          resource_description: resource_description,
          valid: valid?
        }
      end

      def description
        return "invalid path=#{path_info.inspect} script=#{script_name.inspect}" unless valid?

        "path=#{path.inspect} match=#{match_path.inspect} resource=#{resource_description}"
      end
      alias to_s description
    end

    # Pluggable convention that turns a Rack env into the actual resource a
    # request addresses.
    #
    # Pass an instance (or any object responding to #call/#select) through the
    # :path_selector middleware option. The default selector honors the mount
    # prefix already present in SCRIPT_NAME and combines it with the cleaned
    # PATH_INFO, while keeping the mount-relative PATH_INFO for existing rules.
    # This is what lets two middleware positions agree on the actual resource.
    class PathSelector
      def self.select(env, &resolver)
        new(&resolver).select(env)
      end

      def initialize(&resolver)
        @resolver = resolver
      end

      def call(env)
        select(env)
      end

      def select(env)
        raw_script = env[Rack::Cors::SCRIPT_NAME]
        raw_path = env[Rack::Cors::PATH_INFO]

        script_name = normalize(raw_script)
        path_info = normalize(raw_path)

        unless valid_component?(script_name) && valid_component?(path_info)
          return PathSelection.invalid(script_name: raw_script, path_info: raw_path)
        end

        # When Rack::Cors wraps the whole app, SCRIPT_NAME is empty and PATH_INFO
        # already contains the mounted path. When it is installed inside a mount,
        # URLMap moves the prefix into SCRIPT_NAME; combining both yields the
        # same actual path in either position.
        actual_path = combine(script_name, path_info)
        unless valid_component?(actual_path)
          return PathSelection.invalid(script_name: script_name, path_info: path_info)
        end

        selection = PathSelection.new(
          script_name: script_name,
          path_info: path_info,
          path: actual_path,
          match_path: path_info
        )
        selection.resource = resolve(selection, env) if @resolver
        selection
      end

      protected

      def resolve(selection, env)
        case @resolver.arity
        when 0 then @resolver.call
        when 1 then @resolver.call(selection)
        else @resolver.call(selection, env)
        end
      end

      def normalize(value)
        return nil if value.nil?
        return '' if value.empty?

        path = Rack::Utils.unescape_path(value)
        path = Rack::Utils.clean_path_info(path) if Rack::Utils.valid_path?(path)
        path
      end

      def valid_component?(value)
        !value.nil? && Rack::Utils.valid_path?(value)
      end

      def combine(script_name, path_info)
        return path_info if script_name.empty?
        return script_name if path_info.empty?

        joined = "#{script_name}#{path_info}"
        joined = "/#{joined}" unless joined.start_with?('/')
        joined = Rack::Utils.clean_path_info(joined) if Rack::Utils.valid_path?(joined)
        joined
      end
    end
  end
end
