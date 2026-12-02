require "request_store/version"
require "request_store/middleware"
require "request_store/railtie" if defined?(Rails::Railtie)

module RequestStore
  def self.store
    Thread.current[:request_store] ||= {}
  end

  def self.store=(store)
    Thread.current[:request_store] = store
  end

  def self.clear!
    Thread.current[:request_store] = {}
  end

  def self.begin!
    Thread.current[:request_store_active] = true
  end

  def self.end!
    Thread.current[:request_store_active] = false
  end

  def self.active?
    Thread.current[:request_store_active] || false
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

  def self.capture(*keys)
    captured = {}
    keys.flatten.each do |key|
      captured[key] = store[key] if store.key?(key)
    end
    captured
  end

  def self.restore(captured)
    raise ArgumentError, "RequestStore.restore requires a block" unless block_given?

    previous_store = store
    previous_active = active?

    self.store = captured.dup

    begin
      yield
    ensure
      self.store = previous_store
      Thread.current[:request_store_active] = previous_active
    end
  end
end
