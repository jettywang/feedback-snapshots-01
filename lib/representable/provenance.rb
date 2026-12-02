module Representable
  # Opt-in documentation of where rendered fields came from.
  #
  # A dossier is filled while the regular render pipeline already runs. It
  # never calls a getter, reader, filter or serializer a second time: it only
  # records the values and decisions that the pipeline actually produced.
  #
  #   dossier = Representable::Provenance.dossier
  #   json    = SongRepresenter.new(song).to_hash(provenance: dossier)
  #   dossier.document   # => the same response the caller received
  #   dossier.entries    # => one record per rendered property
  module Provenance
    FUNCTION_CONSTANTS = %i[
      GetValue Getter RenderDefault RenderFilter Serializer Serialize
      AssignAs AssignName WriteFragment Stop StopOnExcluded StopOnSkipable
      If Prepare Decorate Deserializer Default SkipRender Writer
    ].freeze

    class << self
      def dossier
        Dossier.new
      end

      # Called from Representable::Declarative#property. Framework frames are
      # skipped so the record points at the application's declaration.
      def declaration_for(locations, owner, name)
        location = locations.find do |loc|
          path = loc.absolute_path || loc.path
          next false if path.nil?
          next false if path.start_with?("<internal:")
          next false if path.include?("/representable/")
          next false if path.include?("/declarative-")
          next false if path.include?("/trailblazer-option-")
          next false if path.include?("/uber-")
          true
        end

        return unless location

        {
          owner: owner_name(owner),
          file: location.absolute_path || location.path,
          line: location.lineno,
          label: location.label,
          name: name.to_s,
        }
      end

      def owner_name(owner)
        name = owner.name if owner.respond_to?(:name)
        return name if name && !name.empty?

        owner.inspect.gsub(/0x\h+/, "0x")
      end

      def function_name(function)
        if defined?(Collect::Hash)
          return "Collect::Hash" if function.is_a?(Collect::Hash)
          return "Collect::Hash" if function.is_a?(Class) && function <= Collect::Hash
        end
        if defined?(Collect)
          return "Collect" if function.is_a?(Collect)
          return "Collect" if function.is_a?(Class) && function <= Collect
        end

        FUNCTION_CONSTANTS.each do |name|
          next unless Representable.const_defined?(name, false)
          return name.to_s if Representable.const_get(name, false).equal?(function)
        end

        class_name = function.class.name
        return class_name if class_name && class_name != "Proc"

        if function.respond_to?(:source_location) && (location = function.source_location)
          "proc@#{File.basename(location[0])}:#{location[1]}"
        else
          function.inspect
        end
      end

      def dossier_from(options)
        return unless options

        (options[:options] || options)[:provenance]
      end
    end

    # One property that took part in a render, with the rules and values the
    # pipeline really used for it.
    class Field
      attr_accessor :name, :as, :index, :declaration, :options_used, :getter, :exec_context,
                    :steps, :raw, :value, :written, :source, :defaulted, :transformed,
                    :skipped, :note, :write_sequence, :parent, :collection,
                    :collision, :collision_group, :attribution, :shadowed

      def initialize
        @steps = []
        @defaulted = false
        @transformed = false
        @collision = false
        @shadowed = false
        @collection = false
      end

      def path
        prefix = parent ? parent.path : []
        (prefix + [name] + (index.nil? || !parent ? [] : [index])).compact
      end

      def output_path
        base = parent ? parent.output_path : []
        base = base + [index] if parent && !index.nil?

        (base + [as || name]).compact
      end

      def skipped?
        !skipped.nil?
      end

      def undetermined?
        source == :undetermined || attribution == :ambiguous
      end

      def to_h
        {
          path: path,
          name: name,
          as: as,
          index: index,
          output_path: output_path,
          source: source,
          determined: !undetermined?,
          skipped: skipped,
          defaulted: defaulted,
          transformed: transformed,
          collection: collection,
          raw: raw,
          value: value,
          written: written,
          declaration: declaration,
          options: options_used,
          getter: getter,
          exec_context: exec_context,
          collision: collision,
          collision_group: collision_group,
          attribution: attribution,
          shadowed: shadowed,
          note: note,
          steps: steps.map(&:to_h),
        }
      end
    end

    class Step
      attr_reader :name, :input, :output

      def initialize(name, input, output)
        @name = name
        @input = input
        @output = output
      end

      def to_h
        {name: name, input: input, output: output}
      end
    end

    class Dossier
      attr_reader :entries, :document, :wrap

      def initialize
        @entries = []
        @write_sequence = 0
        @finished = false
        @parent_stack = []
        @getter_calls = 0
      end

      # Counts how many times a value getter was invoked while this dossier
      # was active. Useful to prove the dossier doesn't call getters again.
      attr_accessor :getter_calls

      # Nested representers push their binding here so child fields can build
      # document-relative paths without re-reading the object graph.
      def current_parent
        @parent_stack.last && @parent_stack.last[0]
      end

      def current_index
        @parent_stack.last && @parent_stack.last[1]
      end

      def with_parent(field, index = nil)
        @parent_stack.push([field, index])
        yield
      ensure
        @parent_stack.pop
      end

      def with_index(index)
        return yield if @parent_stack.empty?

        parent, previous = @parent_stack.pop
        @parent_stack.push([parent, index])
        yield
      ensure
        @parent_stack.pop
        @parent_stack.push([parent, previous]) if parent
      end

      def record(field)
        @write_sequence += 1
        field.write_sequence = @write_sequence
        @entries << field
        field
      end

      # Called by the outer format entry point once the response is complete.
      def finish!(document, wrap: nil)
        return self if @finished

        @document = document
        @wrap = wrap
        resolve_collisions!
        @finished = true
        self
      end

      def finished?
        @finished
      end

      # The Hash-based pipeline finishes with a Hash, but JSON/XML/YAML expose
      # text. Align the dossier with the exact response text without touching
      # the recorded entries.
      def refresh_document(document)
        @document = document if @finished
        self
      end

      def [](name)
        entries.find { |entry| entry.name.to_s == name.to_s }
      end

      # Convenience for nested paths: dossier.at("provider.name")
      def at(path)
        entries_for(path.to_s.split(".")).first
      end

      def entries_for(path)
        entries.select { |entry| entry.output_path == Array(path) }
      end

      def undetermined
        entries.select(&:undetermined?)
      end

      # Number of distinct output fields whose source could not be decided.
      def undetermined_count
        undetermined_fields.size
      end

      def undetermined_fields
        undetermined.map(&:output_path).uniq
      end

      def sources
        entries.each_with_object({}) { |entry, hash| hash[entry.output_path] = entry.source }
      end

      def compare(other)
        Comparison.new(self, other)
      end

      def to_h
        {
          document: document,
          wrap: @wrap,
          entries: entries.map(&:to_h),
          undetermined_count: undetermined_count,
          undetermined_fields: undetermined_fields,
        }
      end

      def inspect
        "#<Representable::Provenance::Dossier entries=#{entries.size} undetermined=#{undetermined_count}>"
      end

      private

      # Another declaration may write the same output key. Different values can
      # be attributed through write order; identical values cannot tell which
      # declaration the final response carries.
      def resolve_collisions!
        entries.group_by(&:output_path).each do |path, group|
          active = group.reject(&:skipped?)
          next if active.size < 2

          if active.map(&:written).uniq.size == 1
            active.each do |entry|
              entry.collision = true
              entry.collision_group = path
              entry.attribution = :ambiguous
              entry.note = "multiple declarations wrote #{path.inspect} with the same value"
            end
          end

          active[0...-1].each do |entry|
            entry.shadowed = true
            entry.note ||= "value was overwritten later in the same document"
          end
        end
      end
    end

    class Comparison
      attr_reader :left, :right

      def initialize(left, right)
        @left = left
        @right = right
      end

      def documents_equal?
        left.document == right.document
      end

      def identical_fields
        left.sources.keys & right.sources.keys
      end

      def differing_fields
        identical_fields.reject { |path| left.sources[path] == right.sources[path] }
      end

      def undetermined_counts
        {left: left.undetermined_count, right: right.undetermined_count}
      end

      def to_h
        {
          documents_equal: documents_equal?,
          left_document: left.document,
          right_document: right.document,
          identical_fields: identical_fields,
          differing_fields: differing_fields,
          undetermined: undetermined_counts,
          left_undetermined: left.undetermined_fields,
          right_undetermined: right.undetermined_fields,
        }
      end
    end

    # Assigns paths using the parent stack of the active dossier.
    module Paths
      module_function

      def attach(field, dossier, options)
        field.parent = dossier.current_parent if dossier
        field.index = dossier.current_index if dossier
      end
    end

    # Builds a Field from a binding without evaluating any option.
    module Renderer
      module_function

      def build_field(binding, options)
        definition = binding.instance_variable_get(:@definition)
        raw_options = definition.respond_to?(:provenance_options) ? definition.provenance_options : {}
        getter_option = raw_options[:getter]
        dossier = Provenance.dossier_from(options)

        field = Field.new
        field.name = binding.name == "_self" ? nil : binding.name
        Paths.attach(field, dossier, options)
        field.collection = !!binding.array?
        field.options_used = meaningful_options(raw_options)
        field.declaration = definition.respond_to?(:provenance_declaration) ? definition.provenance_declaration : nil
        field.exec_context = raw_options[:exec_context] || :represented
        field.getter = getter_details(getter_option, binding, field.exec_context)
        field
      end

      def meaningful_options(options)
        options.each_with_object([]) do |(key, value), keys|
          next if value.nil?
          next if value.respond_to?(:empty?) && value.empty?

          keys << key
        end
      end

      def getter_details(getter_option, binding, exec_context)
        if getter_option.nil?
          return {kind: :method, name: binding.getter.to_s, symbol: binding.getter.to_sym,
                  exec_context: exec_context}
        end

        case getter_option
        when Symbol
          {kind: :method, name: getter_option.to_s, symbol: getter_option, exec_context: exec_context}
        when Proc
          location = getter_option.source_location
          {kind: :proc, file: location && location[0], line: location && location[1],
           exec_context: exec_context}
        else
          {kind: :callable, class: getter_option.class.name, exec_context: exec_context}
        end
      end

      def finalize_field(field, trace)
        field.steps = trace.steps
        field.skipped = trace.skipped_by
        field.raw = trace.raw
        field.value = trace.value
        field.written = trace.written
        field.as = trace.as if trace.as
        field.collection = true if trace.collection?

        # Writer is a terminal pipeline step: it writes the document itself and
        # returns Pipeline::Stop. That stop is not a skipped field.
        if trace.writer?
          infer_writer(field, trace)
          return
        end

        if trace.skipped_by
          field.source = :skipped
          field.note ||= "pipeline stopped at #{trace.skipped_by}"
          return
        end

        field.source = classify(trace)
        field.transformed = trace.transformed?
        field.defaulted = trace.defaulted?
      end

      def classify(trace)
        return :default if trace.defaulted?
        return :nested if trace.nested?
        return :nested if trace.typed_collection?
        return :transform if trace.transformed?
        return :collection if trace.collection? && !trace.raw_seen?
        return :getter if trace.raw_seen?

        :undetermined
      end

      def infer_writer(field, trace)
        field.source = :writer
        field.as = nil
        changed = trace.writer_changes

        if changed.size == 1
          key, value = changed.first
          field.as = key
          field.written = value
          return
        end

        field.source = :undetermined
        field.note =
          if changed.empty?
            "writer left the document unchanged; cannot determine whether it wrote"
          else
            "writer changed #{changed.size} document keys, cannot attribute a single field"
          end
      end
    end

    # Runs the pipeline that is already compiled and records each step's real
    # memo. It does not evaluate options or call getters itself.
    class Trace
      attr_accessor :value
      attr_reader :steps, :raw, :as, :skipped_by, :written

      def initialize(binding, options)
        @binding = binding
        @options = options
        @steps = []
        @raw = nil
        @value = nil
        @as = nil
        @skipped_by = nil
        @defaulted = false
        @nested = false
        @transformed = false
        @collection = false
        @raw_seen = false
        @writer = false
        @writer_before = nil
      end

      def before_call(function)
        return unless Provenance.function_name(function) == "Writer"

        @writer_before = snapshot_doc
      end

      def add(function, input, output, options = @options)
        name = Provenance.function_name(function)
        steps << Step.new(name, input, output)

        case name
        when "GetValue", "Getter"
          @raw = output
          @raw_seen = true
          @value = output
        when "RenderDefault"
          # The function is always present when :default is declared; it is
          # only effective when the value is skipable.
          @defaulted = true if @binding.skipable_empty_value?(input)
          @value = output
        when "RenderFilter"
          @transformed = true
          @value = output
        when "Serialize", "Serializer"
          @nested = true
          @value = output
        when "Collect", "Collect::Hash"
          @collection = true
          @value = output
        when "AssignName", "AssignAs"
          @as = options[:as]
        when "WriteFragment"
          @as = options[:as] if options[:as]
          @written = input
        when "Writer"
          @writer = true
          @value = input
        else
          @value = output
        end

        output
      end

      def stop!(function)
        @skipped_by = Provenance.function_name(function)
      end

      def defaulted?
        @defaulted
      end

      def nested?
        @nested
      end

      def transformed?
        @transformed
      end

      def collection?
        @collection
      end

      def typed_collection?
        @collection && @binding.representable?
      end

      def raw_seen?
        @raw_seen
      end

      def writer?
        @writer
      end

      def writer_changes
        before = @writer_before || {}
        after = @options[:doc] || {}
        return [] unless before.is_a?(::Hash) && after.is_a?(::Hash)

        (before.keys | after.keys).each_with_object([]) do |key, changes|
          next if before.key?(key) == after.key?(key) && before[key] == after[key]

          changes << [key, after[key]]
        end
      end

      private

      def snapshot_doc
        doc = @options[:doc]
        doc.is_a?(::Hash) ? doc.dup : doc
      end
    end
  end
end
