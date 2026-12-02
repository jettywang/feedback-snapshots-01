require "request_store/version"
require "request_store/middleware"
require "request_store/railtie" if defined?(Rails::Railtie)

module RequestStore
  # Thread-local key holding one entry per nested request level. Each entry is
  # that level's store hash; the last entry is the currently active level.
  STACK_THREAD_KEY = :request_store_stack

  def self.store
    stack.last || (Thread.current[:request_store] ||= {})
  end

  def self.store=(store)
    if stack.empty?
      Thread.current[:request_store] = store
    else
      stack[-1] = store
      Thread.current[:request_store] = store
    end
  end

  # Drops every level and its data, leaving the thread as if no request had
  # run. Used when the outermost level exits and between independent requests.
  def self.clear!
    Thread.current[STACK_THREAD_KEY] = []
    Thread.current[:request_store] = {}
  end

  # Enters a new level. The enclosing level stays on the stack untouched and a
  # fresh store is installed, so same-named keys in nested Rack apps cannot
  # overwrite each other. Pass :inherited to explicitly hand context down;
  # nothing is shared implicitly.
  def self.begin!(inherited: nil)
    stack.push(inherited ? inherited.dup : {})
    Thread.current[:request_store] = stack.last
  end

  # Leaves the current level, restoring the enclosing level's store. When the
  # outermost level exits, all per-request data is cleared.
  def self.end!
    return if stack.empty?

    stack.pop
    if stack.empty?
      Thread.current[:request_store] = {}
    else
      Thread.current[:request_store] = stack.last
    end
  end

  def self.active?
    !stack.empty?
  end

  def self.depth
    stack.size
  end

  # Runs a block inside a nested level. Context from the current store is only
  # passed down through :inherited; the enclosing store is restored afterwards,
  # even if the block raises.
  def self.with_store(inherited: nil)
    begin!(inherited: inherited)
    yield
  ensure
    end!
  end

  def self.read(key)
    store[key]
  end

  def self.[](key)
    store[key]
  end

  def self.write(key, value)
    store[key] = value
  end

  def self.[]=(key, value)
    store[key] = value
  end

  def self.exist?(key)
    store.key?(key)
  end

  def self.fetch(key)
    store[key] = yield unless exist?(key)
    store[key]
  end

  def self.delete(key, &block)
    store.delete(key, &block)
  end

  def self.stack
    Thread.current[STACK_THREAD_KEY] ||= []
  end
  private_class_method :stack
end
