require 'mustache/context_miss'

class Mustache

  # A Context represents the context which a Mustache template is
  # executed within. All Mustache tags reference keys in the Context.
  #
  class Context

    # Initializes a Mustache::Context.
    #
    # @param [Mustache] mustache A Mustache instance.
    #
    def initialize(mustache)
      @stack = [mustache]
      @partial_template_cache = {}
      initial = mustache.respond_to?(:allowed_fields) ? mustache.allowed_fields : nil
      @allowed_fields = normalize_fields(initial)
      @accessed_fields = []
      @denied_fields = []
    end

    # Restricts the data fields that may be read while rendering to the
    # given names. Pass nil to remove the restriction. The scope is kept
    # on the context itself, so any duplicated context used to re-render
    # a dynamic section or lambda inherits the same approved fields.
    #
    # @param [Array<String,Symbol>,nil] fields Approved field names, or nil.
    # @return [Context] Returns the Context.
    def restrict_to_fields(fields)
      @allowed_fields = normalize_fields(fields)
      self
    end

    # Is field access limited to an explicit allow list?
    #
    # @return [Boolean] true when an approved field scope is active.
    def field_restricted?
      !@allowed_fields.nil?
    end

    # Whether the named field falls inside the currently approved scope.
    # Without an active scope every field is considered allowed.
    #
    # @param [String,Symbol] field The field to check.
    # @return [Boolean] true when the field may be read.
    def allows_field?(field)
      !field_restricted? || @allowed_fields.include?(field.to_s)
    end

    # Names of the fields that were actually read through an approved scope.
    #
    # @return [Array<String>] Distinct approved field names that were read.
    def accessed_fields
      @accessed_fields.uniq
    end

    # Names of the fields whose reads were refused by the active scope.
    #
    # @return [Array<String>] Distinct out-of-scope field names that were requested.
    def denied_fields
      @denied_fields.uniq
    end

    # A {{>partial}} tag translates into a call to the context's
    # `partial` method, which would be this sucker right here.
    #
    # If the Mustache view handling the rendering (e.g. the view
    # representing your profile page or some other template) responds
    # to `partial`, we call it and render the result.
    #
    def partial(name, indentation = '')
      # Look for the first Mustache in the stack.
      mustache = mustache_in_stack

      # Indent the partial template by the given indentation.
      part = mustache.partial(name).to_s.gsub(/^/, indentation)

      # Get a template object for the partial and render the result.
      template_for_partial(part).render(self)
    end

    def template_for_partial(partial)
      @partial_template_cache[partial] ||= Template.new(partial)
    end

    # Find the first Mustache in the stack.
    #
    # If we're being rendered inside a Mustache object as a context,
    # we'll use that one.
    #
    # @return [Mustache] First Mustache in the stack.
    #
    def mustache_in_stack
      @mustache_in_stack ||= @stack.find { |frame| frame.is_a?(Mustache) }
    end

    # Allows customization of how Mustache escapes things.
    #
    # @param [Object] value Value to escape.
    #
    # @return [String] Escaped string.
    #
    def escape(value)
      mustache_in_stack.escape(value)
    end

    # Adds a new object to the context's internal stack.
    #
    # @param [Object] new_obj Object to be added to the internal stack.
    #
    # @return [Context] Returns the Context.
    #
    def push(new_obj)
      @stack.unshift(new_obj)
      @mustache_in_stack = nil
      self
    end

    # Removes the most recently added object from the context's
    # internal stack.
    #
    # @return [Context] Returns the Context.
    #
    def pop
      @stack.shift
      @mustache_in_stack = nil
      self
    end

    # Can be used to add a value to the context in a hash-like way.
    #
    # context[:name] = "Chris"
    def []=(name, value)
      push(name => value)
    end

    # Alias for `fetch`.
    def [](name)
      fetch(name, nil)
    end

    # Do we know about a particular key? In other words, will calling
    # `context[key]` give us a result that was set. Basically.
    def has_key?(key)
      fetch(key, false)
    rescue ContextMiss
      false
    end

    # Similar to Hash#fetch, finds a value by `name` in the context's
    # stack. You may specify the default return value by passing a
    # second parameter.
    #
    # If no second parameter is passed (or raise_on_context_miss is
    # set to true), will raise a ContextMiss exception on miss.
    def fetch(name, default = :__raise)
      gate_field_access!(name)

      @stack.each do |frame|
        # Prevent infinite recursion.
        next if frame == self

        value = find(frame, name, :__missing)
        return value if :__missing != value
      end

      if default == :__raise || mustache_in_stack.raise_on_context_miss?
        raise ContextMiss.new("Can't find #{name} in #{@stack.inspect}")
      else
        default
      end
    end

    # Finds a key in an object, using whatever method is most
    # appropriate. If the object is a hash, does a simple hash lookup.
    # If it's an object that responds to the key as a method call,
    # invokes that method. You get the idea.
    #
    # @param [Object] obj The object to perform the lookup on.
    # @param [String,Symbol] key The key whose value you want
    # @param [Object] default An optional default value, to return if the key is not found.
    #
    # @return [Object] The value of key in object if it is found, and default otherwise.
    #
    def find(obj, key, default = nil)

      if mustache_in_stack.context_access_security_level == 5 and !obj.instance_of?(Hash)
        # on level 5, object must be exactly Hash
        return context_level_violation("Detected key access attempt for a non-Hash object using '#{key}'", default)
      end

      return find_in_hash(obj.to_hash, key, default) if obj.respond_to?(:to_hash)

      if mustache_in_stack.context_access_security_level >= 4
        # on levels 4 and 5, method access is not allowed
        return context_level_violation("Detected method access attempt using '#{key}'", default)
      end

      unless obj.respond_to?(key)
        # no match for the key, but it may include a hyphen, so try again replacing hyphens with underscores.
        key = key.to_s.tr('-', '_')
        return default unless obj.respond_to?(key)
      end

      if mustache_in_stack.context_access_security_level >= 3 && !obj.class.instance_methods(false).include?(key.to_sym)
        # on level 3, inherited methods are blocked
        return context_level_violation("Detected inherited method '#{key}'", default)
      end

      if mustache_in_stack.context_access_security_level >= 2 && MethodBlacklist.include?(key.to_s)
        # on levels 2 and 3, reflection-based methods are blacklisted
        return context_level_violation("Detected blacklisted reflection-related key '#{key}'", default)
      end

      meth = obj.method(key) rescue proc { obj.send(key) }
      meth.arity == 1 ? meth.to_proc : meth.call
    end

    def current
      @stack.first
    end


    private

    # Enforces the approved field scope for a top-level key lookup.
    # Registered text helpers are presentation methods rather than record
    # fields, so they remain callable; a helper's own data reads still pass
    # through here and stay inside the approved scope.
    def gate_field_access!(name)
      field = name.to_s
      return if !field_restricted? || registered_helper?(field)

      if allows_field?(field)
        @accessed_fields << field
      else
        @denied_fields << field
        raise ContextMiss.new("Field '#{field}' is outside the approved field scope")
      end
    end

    # A registered helper is a user-defined view method, i.e. a method the
    # view responds to that is not part of the Mustache framework itself. This
    # covers helpers inherited from a parent view class while still treating
    # plain framework methods as ordinary access.
    def registered_helper?(field)
      view = mustache_in_stack
      return false unless view.is_a?(Mustache)

      symbol = field.to_sym
      view.respond_to?(symbol) &&
        view.class.instance_methods.include?(symbol) &&
        !Mustache.instance_methods.include?(symbol)
    end

    def normalize_fields(fields)
      return nil if fields.nil?

      Array(fields).map { |field| field.to_s }
    end

    # Fetches a hash key if it exists, or returns the given default.
    def find_in_hash(obj, key, default)
      return obj[key]      if obj.has_key?(key)
      return obj[key.to_s] if obj.has_key?(key.to_s)
      return obj[key]      if obj.respond_to?(:default_proc) && obj.default_proc && obj[key]

      # If default is :__missing then we are from #fetch which is hunting through the stack
      # If default is nil then we are reducing dot notation
      if :__missing != default && mustache_in_stack.raise_on_context_miss?
        raise ContextMiss.new("Can't find #{key} in #{obj}")
      else
        obj.fetch(key, default)
      end
    end
  end
end
