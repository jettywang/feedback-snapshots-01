require "request_store/version"
require "request_store/log_bus"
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
    Thread.current[:request_store_log_bus] = nil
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

  # The log bus for the current request. Assign a configured bus when the
  # application knows which request markers may be shared:
  #
  #   RequestStore.log_bus = RequestStore::LogBus.new(markers: %i[audit tags])
  #
  # The default bus has no marker allowlist, so every explicit marker is
  # accepted. This is only a convenience entry point; LogBus instances can
  # also be created directly. The bus is stored separately from RequestStore's
  # own hash so the application's keys and values remain untouched.
  def self.log_bus
    Thread.current[:request_store_log_bus] ||= LogBus.new
  end

  def self.log_bus=(bus)
    unless bus.is_a?(LogBus)
      raise TypeError, "log bus must be a RequestStore::LogBus"
    end

    Thread.current[:request_store_log_bus] = bus
  end

  def self.log(marker, value = LogBus::NOT_GIVEN, **options)
    log_bus.enqueue(marker, value, **options)
  end

  def self.deliver_logs(receiver = LogBus::NOT_GIVEN, **options)
    log_bus.deliver(receiver, **options)
  end
end
