module RequestStore
  # A per-request queue for log excerpts.
  #
  # The bus captures the requested marker's value when the entry is enqueued
  # and turns it into an independent excerpt immediately. The receiver's
  # approved paths are applied twice: once while capturing, and again when the
  # entry is delivered. The delivery projection intersects the current paths
  # with the paths captured at enqueue time, so a grant made later can never
  # reveal a field that was not approved when the entry was queued.
  class LogBus
    # Used as a default-argument sentinel so nil and false remain valid values.
    NOT_GIVEN = Object.new
    MISSING = Object.new
    private_constant :MISSING

    class Entry
      attr_reader :marker, :receiver, :captured_paths, :captured_denials

      def initialize(bus, marker, receiver, snapshot, paths, denials = [])
        @bus = bus
        @marker = marker
        @receiver = receiver
        @snapshot = snapshot
        @captured_paths = paths.map { |path| path.dup.freeze }.freeze
        @captured_denials = denials.map { |path| path.dup.freeze }.freeze
      end

      # Return a fresh, receiver-specific view of the queued excerpt. Each call
      # starts from the entry's own snapshot, so changing an earlier delivery
      # cannot alter this one or a later entry. The allowed paths are the
      # intersection of enqueue-time and delivery-time grants; both sets of
      # denials then remove any remaining descendants.
      def deliver_to(receiver = @receiver, approvals: NOT_GIVEN)
        current_paths = @bus.approvals_for(receiver, approvals)
        paths = LogBus.intersect_paths(@captured_paths, current_paths)
        denials = @captured_denials + @bus.denials_for(receiver)
        LogBus.project(@snapshot, paths, denials: denials)
      end
      alias deliver deliver_to
      alias excerpt deliver_to

      def to_h(approvals: NOT_GIVEN)
        deliver_to(@receiver, approvals: approvals)
      end

      def snapshot
        LogBus.deep_dup(@snapshot)
      end

      def inspect
        "#<#{self.class.name} marker=#{@marker.inspect} receiver=#{@receiver.inspect}>"
      end
    end

    attr_reader :markers

    def initialize(markers = nil, approvals: nil, default_paths: nil,
                   approval_resolver: nil, **options)
      if options.key?(:markers)
        raise ArgumentError, 'markers given twice' if markers
        markers = options.delete(:markers)
      end

      aliases = options.keys & %i[keys tags marker_keys]
      unless aliases.empty?
        source = aliases.first
        raise ArgumentError, "markers given twice: #{source.inspect}" if markers
        markers = options.delete(source)
        options.delete(:keys) if source != :keys
        options.delete(:tags) if source != :tags
        options.delete(:marker_keys) if source != :marker_keys
      end
      raise ArgumentError, "unknown keyword: #{options.keys.first.inspect}" unless options.empty?

      @marker_sources = normalize_markers(markers)
      @markers = @marker_sources&.keys&.freeze
      @approval_resolver = approval_resolver
      @receiver_approvals = {}
      @receiver_denials = {}
      @default_paths = LogBus.normalize_paths(default_paths)

      if approvals.respond_to?(:call) && approval_resolver.nil?
        @approval_resolver = approvals
      elsif approvals.is_a?(Array)
        @default_paths = LogBus.normalize_paths(approvals)
      elsif approvals.is_a?(Hash)
        @receiver_approvals = approvals
      elsif !approvals.nil?
        raise ArgumentError, "approvals must be a Hash, Array, callable, or nil"
      end

      @queue = []
    end

    # Resolve the paths approved for +receiver+ right now. A caller can pass an
    # explicit +approvals+ set to override the bus and receiver for this
    # delivery.
    def approvals_for(receiver, approvals = NOT_GIVEN)
      return LogBus.normalize_paths(approvals) unless approvals == NOT_GIVEN

      if @receiver_approvals.key?(receiver)
        return LogBus.normalize_paths(@receiver_approvals[receiver])
      end

      if @approval_resolver
        return LogBus.normalize_paths(call_resolver(receiver))
      end

      %i[approved_paths approved_log_paths log_approvals allowed_paths permitted_paths visible_paths].each do |method|
        if receiver.respond_to?(method)
          return LogBus.normalize_paths(receiver.public_send(method))
        end
      end
      if receiver.is_a?(Hash)
        declared = receiver_approvals_for(receiver)
        return LogBus.normalize_paths(declared) unless declared.nil?
      end

      @default_paths
    end
    alias paths_for approvals_for

    # Paths explicitly removed for a receiver. Denials only narrow the paths
    # approved for delivery; they never add fields.
    def denials_for(receiver)
      denied = @receiver_denials.key?(receiver) ? @receiver_denials[receiver] : []

      %i[denied_paths revoked_paths denied_log_paths].each do |method|
        denied += receiver.public_send(method) if receiver.respond_to?(method)
      end

      if receiver.is_a?(Hash)
        %i[denied_paths revoked_paths denied_log_paths denials].each do |key|
          denied += receiver[key] if receiver.key?(key)
          denied += receiver[key.to_s] if receiver.key?(key.to_s)
        end
      end

      LogBus.normalize_paths(denied)
    end
    alias restrictions_for denials_for

    # Add paths for a receiver. Existing entries keep the paths they captured.
    def approve(receiver, paths)
      added = LogBus.normalize_paths(paths)
      current = approvals_for(receiver)
      @receiver_approvals[receiver] = (current + added).uniq

      denied = denials_for(receiver)
      @receiver_denials[receiver] = denied.reject do |denial|
        added.any? { |path| LogBus.prefix_path?(path, denial) || LogBus.prefix_path?(denial, path) }
      end
      self
    end
    alias grant approve
    alias allow approve

    # Remove paths, and every descendant of those paths, for a receiver.
    def revoke(receiver, paths)
      revoked = LogBus.normalize_paths(paths)
      current = approvals_for(receiver)
      kept = current.reject do |existing|
        revoked.any? { |path| LogBus.prefix_path?(path, existing) }
      end
      @receiver_approvals[receiver] = kept
      @receiver_denials[receiver] = (denials_for(receiver) + revoked).uniq
      self
    end
    alias deny revoke

    def set_approvals(receiver, paths)
      @receiver_approvals[receiver] = LogBus.normalize_paths(paths)
      @receiver_denials[receiver] = []
      self
    end
    alias replace_approvals set_approvals

    def clear_approvals(receiver)
      @receiver_approvals.delete(receiver)
      @receiver_denials.delete(receiver)
      self
    end

    # Capture a marker's value now. When no value is passed, the marker's
    # configured RequestStore key is read at this moment. The snapshot is
    # restricted to the paths this receiver approves now; later approvals can
    # only remove paths from the delivered view.
    def enqueue(marker, value = NOT_GIVEN, receiver: nil, approvals: NOT_GIVEN)
      check_marker!(marker)
      source = value == NOT_GIVEN ? RequestStore.read(source_key_for(marker)) : value
      paths = approvals_for(receiver, approvals)
      denials = denials_for(receiver)
      snapshot = LogBus.project(source, paths, denials: denials)
      entry = Entry.new(self, marker, receiver, snapshot, paths, denials)
      @queue << entry
      entry
    end
    alias log enqueue
    alias append enqueue

    def pending(receiver = NOT_GIVEN)
      return @queue.dup if receiver == NOT_GIVEN

      @queue.select { |entry| entry.receiver == receiver }
    end
    alias entries pending

    # Remove and deliver entries in enqueue order. With no receiver, all
    # pending entries are drained. Each recipient gets a new deep copy.
    def deliver(receiver = NOT_GIVEN, approvals: NOT_GIVEN)
      selected =
        if receiver == NOT_GIVEN || receiver.nil?
          queued = @queue
          @queue = []
          queued
        else
          taken, remaining = @queue.partition do |entry|
            entry.receiver == receiver || (entry.receiver.nil? && receiver.nil?)
          end
          @queue = remaining
          taken
        end

      if approvals == NOT_GIVEN
        selected.map { |entry| entry.deliver_to(entry.receiver) }
      else
        selected.map do |entry|
          target = receiver == NOT_GIVEN ? entry.receiver : receiver
          entry.deliver_to(target, approvals: approvals)
        end
      end
    end
    alias flush deliver

    def clear
      @queue = []
      self
    end

    def size
      @queue.size
    end

    def empty?
      @queue.empty?
    end

    def source_key_for(marker)
      @marker_sources ? @marker_sources.fetch(marker) : marker
    end

    def self.normalize_paths(approvals)
      case approvals
      when nil
        []
      when Hash
        flatten_approval_hash(approvals)
      when Array
        normalize_path_array(approvals)
      else
        if approvals.respond_to?(:approved_paths)
          normalize_paths(approvals.approved_paths)
        elsif approvals.respond_to?(:approved_log_paths)
          normalize_paths(approvals.approved_log_paths)
        elsif approvals.respond_to?(:log_approvals)
          normalize_paths(approvals.log_approvals)
        elsif approvals.respond_to?(:allowed_paths)
          normalize_paths(approvals.allowed_paths)
        elsif approvals.respond_to?(:permitted_paths)
          normalize_paths(approvals.permitted_paths)
        elsif approvals.respond_to?(:visible_paths)
          normalize_paths(approvals.visible_paths)
        elsif approvals.respond_to?(:call)
          normalize_paths(approvals.call)
        else
          [[approvals]]
        end
      end
    end

    def self.intersect_paths(left, right)
      left = normalize_paths(left)
      right = normalize_paths(right)
      result = []

      left.each do |left_path|
        right.each do |right_path|
          if prefix_path?(left_path, right_path)
            result << right_path
          elsif prefix_path?(right_path, left_path)
            result << left_path
          end
        end
      end

      result.uniq { |path| path.map { |segment| path_segment_key(segment) } }
    end

    def self.prefix_path?(prefix, path)
      return false if prefix.length > path.length

      prefix.each_with_index.all? do |segment, index|
        path_segments_equal?(segment, path[index])
      end
    end

    def self.project(value, paths, denials: [])
      paths = normalize_paths(paths)
      denials = normalize_paths(denials)
      return empty_like(value) if paths.empty?

      if paths.any?(&:empty?)
        result = deep_dup(value)
      else
        selected = MISSING
        paths.each do |path|
          piece = extract(value, path)
          next if piece.equal?(MISSING)

          selected = selected.equal?(MISSING) ? piece : merge_projection(selected, piece)
        end
        return empty_like(value) if selected.equal?(MISSING)

        result = finalize_projection(selected, value)
      end

      apply_denials(result, denials)
    end

    def self.deep_dup(value, seen = {}.compare_by_identity)
      case value
      when Hash
        return seen[value] if seen.key?(value)

        copy = {}
        seen[value] = copy
        value.each { |key, item| copy[deep_dup(key, seen)] = deep_dup(item, seen) }
        copy
      when Array
        return seen[value] if seen.key?(value)

        copy = []
        seen[value] = copy
        value.each { |item| copy << deep_dup(item, seen) }
        copy
      when String
        value.dup
      when Symbol, Numeric, NilClass, TrueClass, FalseClass, Module
        value
      when Struct
        return seen[value] if seen.key?(value)

        copy = value.dup
        seen[value] = copy
        value.each_pair do |member, item|
          copy[member] = deep_dup(item, seen)
        end
        copy
      else
        return seen[value] if seen.key?(value)

        begin
          copy = value.dup
        rescue TypeError
          return value
        end

        seen[value] = copy
        value.instance_variables.each do |ivar|
          copy.instance_variable_set(ivar, deep_dup(value.instance_variable_get(ivar), seen))
        end
        copy
      end
    end

    # Return the requested subtree, or MISSING when no part of the path exists.
    # Wrapping every selected leaf in its parent hash is important: it keeps
    # sibling context separate until multiple paths are merged.
    def self.extract(value, path)
      return deep_dup(value) if path.empty?

      if value.is_a?(Hash)
        found, actual_key = resolve_key(value, path.first)
        return MISSING unless found

        child = value[actual_key]
        if path.length == 1
          { actual_key => deep_dup(child) }
        else
          piece = extract(child, path.drop(1))
          piece.equal?(MISSING) ? MISSING : { actual_key => piece }
        end
      elsif value.is_a?(Array)
        if path.first.is_a?(Integer)
          index = path.first
          index += value.length if index < 0
          return MISSING unless index >= 0 && index < value.length

          child = value[index]
          piece = path.length == 1 ? deep_dup(child) : extract(child, path.drop(1))
          return MISSING if piece.equal?(MISSING)

          result = Array.new(value.length, MISSING)
          result[index] = piece
          result
        else
          pieces = value.map { |item| extract(item, path) }
          return MISSING if pieces.all? { |piece| piece.equal?(MISSING) }

          pieces
        end
      else
        MISSING
      end
    end

    def self.merge_projection(left, right)
      return right if left.equal?(MISSING)
      return left if right.equal?(MISSING)

      if left.is_a?(Hash) && right.is_a?(Hash)
        right.each do |key, value|
          if left.key?(key)
            left[key] = merge_projection(left[key], value)
          else
            left[key] = value
          end
        end
        left
      elsif left.is_a?(Array) && right.is_a?(Array)
        length = [left.length, right.length].max
        Array.new(length) do |index|
          if index >= left.length
            right[index]
          elsif index >= right.length
            left[index]
          else
            merge_projection(left[index], right[index])
          end
        end
      else
        right
      end
    end

    def self.apply_denials(value, denials)
      denials.each do |denial|
        value = remove_denied(value, denial)
      end
      value
    end

    def self.remove_denied(value, path)
      return MISSING if path.empty?

      if value.is_a?(Hash)
        found, actual_key = resolve_key(value, path.first)
        return value unless found

        if path.length == 1
          value.delete(actual_key)
        else
          child = remove_denied(value[actual_key], path.drop(1))
          if child.equal?(MISSING)
            value.delete(actual_key)
          else
            value[actual_key] = child
          end
        end
        value
      elsif value.is_a?(Array)
        if path.first.is_a?(Integer)
          index = path.first
          index += value.length if index < 0
          return value unless index >= 0 && index < value.length

          if path.length == 1
            value[index] = MISSING
          else
            child = remove_denied(value[index], path.drop(1))
            value[index] = child.equal?(MISSING) ? MISSING : child
          end
          value.map { |item| item.equal?(MISSING) ? nil : item }
        else
          value.map do |item|
            child = remove_denied(item, path)
            child.equal?(MISSING) ? nil : child
          end
        end
      else
        value
      end
    end

    def self.finalize_projection(value, source)
      return empty_like(source) if value.equal?(MISSING)

      case value
      when Hash
        value.each_with_object({}) do |(key, item), result|
          result[key] = finalize_projection(item, item) unless item.equal?(MISSING)
        end
      when Array
        value.map { |item| item.equal?(MISSING) ? nil : finalize_projection(item, item) }
      else
        value
      end
    end

    def self.empty_like(value)
      case value
      when Hash then {}
      when Array then []
      else nil
      end
    end

    def self.normalize_path_array(approvals)
      return [] if approvals.empty?

      if approvals.all? { |item| item.is_a?(Array) }
        approvals.map { |path| normalize_path(path) }
      else
        [normalize_path(approvals)]
      end
    end

    def self.normalize_path(path)
      if (path.is_a?(String) || path.is_a?(Symbol)) && path.to_s.match?(/[\.\/]/)
        return path.to_s.split(/[\/.]/).map { |segment| segment.empty? ? nil : segment }.compact.freeze
      end

      path = [path] unless path.is_a?(Array)
      path.map do |segment|
        unless segment.is_a?(Symbol) || segment.is_a?(String) || segment.is_a?(Integer)
          raise ArgumentError, "approval paths must contain String, Symbol, or Integer keys"
        end
        segment
      end.freeze
    end

    def self.flatten_approval_hash(hash, prefix = [], result = [])
      if hash.empty?
        result << prefix.dup.freeze unless prefix.empty?
        return result
      end

      hash.each do |key, value|
        path = prefix + [key]
        case value
        when Hash
          flatten_approval_hash(value, path, result)
        when Array
          if value.empty?
            result << path.freeze
          elsif value.all? { |item| item.is_a?(Array) }
            value.each do |sub_path|
              result << (path + normalize_path(sub_path)).freeze
            end
          else
            value.each { |segment| result << (path + [segment]).freeze }
          end
        else
          result << path.freeze
        end
      end
      result
    end

    def self.resolve_key(hash, wanted)
      return [true, wanted] if hash.key?(wanted)

      if wanted.is_a?(String) || wanted.is_a?(Symbol)
        alternative = hash.keys.find do |candidate|
          (candidate.is_a?(String) || candidate.is_a?(Symbol)) && candidate.to_s == wanted.to_s
        end
        return [true, alternative] unless alternative.nil?
      end

      [false, nil]
    end

    def self.path_segments_equal?(left, right)
      return true if left == right

      (left.is_a?(String) || left.is_a?(Symbol)) &&
        (right.is_a?(String) || right.is_a?(Symbol)) &&
        left.to_s == right.to_s
    end

    def self.path_segment_key(segment)
      segment.is_a?(Symbol) ? segment.to_s : segment
    end

    private

    def normalize_markers(markers)
      return nil if markers.nil?

      if markers.is_a?(Hash)
        markers.each_with_object({}) do |(marker, source), result|
          result[marker] = source
        end.freeze
      else
        Array(markers).each_with_object({}) { |marker, result| result[marker] = marker }.freeze
      end
    end

    def check_marker!(marker)
      return unless @marker_sources

      unless @marker_sources.key?(marker)
        raise ArgumentError, "unknown log marker: #{marker.inspect}"
      end
    end

    def receiver_approvals_for(receiver)
      %i[approved_paths approved_log_paths log_approvals allowed_paths permitted_paths
         visible_paths approvals paths].each do |key|
        return receiver[key] if receiver.key?(key)
        return receiver[key.to_s] if receiver.key?(key.to_s)
      end
      nil
    end

    def call_resolver(receiver)
      return @approval_resolver.call(receiver, self) if resolver_takes_bus?

      @approval_resolver.call(receiver)
    end

    def resolver_takes_bus?
      return false unless @approval_resolver.respond_to?(:arity)

      arity = @approval_resolver.arity
      arity == 2 || arity < -1
    end
  end
end
