class ConnectionPool
  # A transparent proxy that checks a connection out of the pool for every
  # forwarded call and checks it back in immediately afterwards.
  #
  # By default the wrapper is the full proxy: every method (other than the
  # wrapper's own control methods) is forwarded to a connection borrowed from
  # the pool, and +respond_to?+ probes the current connection. This is the
  # behavior internal application code relies on.
  #
  # Monitoring code can be given an optional, explicit permission by passing
  # +:monitoring_methods+ (or using {ConnectionPool::Wrapper.monitoring}).
  # The value is the list of registered health-check method names the
  # monitoring role is allowed to reach. The same rule is applied by both
  # +respond_to?+ and +method_missing+:
  #
  #   * a method that is not registered is rejected before any connection is
  #     borrowed, so ordinary business methods can neither trigger a checkout
  #     nor be forwarded through the monitoring entry;
  #   * a registered method is still confirmed on the connection that is
  #     borrowed for that particular probe/call, so dynamically implemented
  #     health checks and clients replaced after an earlier probe are handled
  #     correctly. Probe results are never cached as a capability.
  #
  # The timeout and check-in behavior of the underlying pool is unchanged:
  # when no connection can be borrowed the existing
  # +ConnectionPool::TimeoutError+ propagates and the pool accounting stays
  # correct.
  #
  # The full proxy and the monitoring view may share the same pool:
  #
  #   pool = ConnectionPool.new(size: 1) { Client.new }
  #   app = ConnectionPool::Wrapper.new(pool: pool)            # full proxy
  #   monitor = ConnectionPool::Wrapper.monitoring([:health_check], pool: pool)
  #
  #   monitor.respond_to?(:health_check) # probes the current connection
  #   monitor.health_check                # borrows, confirms and calls it
  #   monitor.business_report             # NoMethodError, no borrow
  #   app.business_report                 # still forwarded by the full proxy
  class Wrapper < ::BasicObject
    METHODS = [:with, :pool_shutdown, :pool_size, :pool_available, :wrapped_pool, :monitoring_methods, :monitoring].freeze

    # Object-protocol methods the monitoring view answers about the wrapper
    # itself instead of probing or forwarding to the pooled client.
    INTROSPECTION_METHODS = [:inspect, :to_s, :class, :is_a?, :kind_of?].freeze

    # Builds a monitoring-only wrapper that shares +options+ (typically
    # +pool:+ or the pool construction options) and only exposes the
    # registered +methods+ (the allowed health checks).
    def self.monitoring(methods, **options, &block)
      options[:monitoring_methods] = methods
      new(**options, &block)
    end

    def initialize(**options, &block)
      @monitoring_methods = normalize_monitoring_methods(options.delete(:monitoring_methods))
      @pool = options.fetch(:pool) { ::ConnectionPool.new(**options, &block) }
    end

    # Returns a monitoring-only view of this wrapper's pool that only exposes
    # the registered +methods+ (the allowed health checks). The receiver is
    # unchanged and keeps acting as the unrestricted full proxy.
    def monitoring(methods)
      ::ConnectionPool::Wrapper.monitoring(methods, pool: @pool)
    end

    # Frozen array of registered monitoring method symbols, or +nil+ when
    # the wrapper is the unrestricted full proxy.
    attr_reader :monitoring_methods

    def wrapped_pool
      @pool
    end

    def with(**kwargs, &block)
      @pool.with(**kwargs, &block)
    end

    def pool_shutdown(&block)
      @pool.shutdown(&block)
    end

    def pool_size
      @pool.size
    end

    def pool_available
      @pool.available
    end

    def inspect
      if monitoring_restricted?
        "#<#{::ConnectionPool::Wrapper} monitoring_methods=#{@monitoring_methods.inspect}>"
      else
        with { |connection| connection.inspect }
      end
    end

    def to_s
      if monitoring_restricted?
        inspect
      else
        with { |connection| connection.to_s }
      end
    end

    def respond_to?(id, *args, **kwargs)
      return true if METHODS.include?(id) || INTROSPECTION_METHODS.include?(id)
      return false if monitoring_restricted? && !monitoring_registered?(id)

      with { |connection| connection.respond_to?(id, *args, **kwargs) }
    end

    def respond_to_missing?(id, *args, **kwargs)
      return true if INTROSPECTION_METHODS.include?(id)
      return false if monitoring_restricted? && !monitoring_registered?(id)

      with { |connection| connection.respond_to?(id, *args, **kwargs) }
    end

    def method_missing(name, *args, **kwargs, &block)
      if monitoring_restricted?
        return monitoring_introspection(name, args) if introspection_via_missing?(name)

        unless monitoring_registered?(name)
          ::Kernel.raise(::NoMethodError,
            "undefined method `#{name}' for #{::ConnectionPool::Wrapper}: " \
            "monitoring permission allows only #{@monitoring_methods.inspect}")
        end

        with do |connection|
          # Re-run the same capability rule against the connection borrowed
          # for this call; an earlier probe may have seen a different client.
          unless connection.respond_to?(name)
            ::Kernel.raise(::NoMethodError,
              "undefined method `#{name}': registered monitoring check is not " \
              "available on the current pooled connection")
          end

          connection.send(name, *args, **kwargs, &block)
        end
      else
        with do |connection|
          connection.send(name, *args, **kwargs, &block)
        end
      end
    end

    private

    def monitoring_restricted?
      !@monitoring_methods.nil?
    end

    def monitoring_registered?(name)
      name = name.to_sym if name.respond_to?(:to_sym)
      @monitoring_methods.include?(name)
    end

    def introspection_via_missing?(name)
      name == :class || name == :is_a? || name == :kind_of?
    end

    def monitoring_introspection(name, args)
      case name
      when :class
        ::ConnectionPool::Wrapper
      when :is_a?, :kind_of?
        args.first === self
      end
    end

    def normalize_monitoring_methods(methods)
      return nil if methods.nil?

      list = methods.respond_to?(:map) ? methods : [methods]
      list.map { |method_name| method_name.to_sym }.freeze
    end
  end
end
