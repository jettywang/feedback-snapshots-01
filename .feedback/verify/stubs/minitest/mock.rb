# Functional shim for minitest 6, where minitest/mock ships as a separate gem.
# Implements the small surface Sidekiq's tests rely on: Minitest::Mock and
# Object#stub.
require "minitest"

module Minitest
  class Mock
    def initialize(expectations = {})
      @expectations = []
      @actual_calls = []
      expectations.each { |name, retval| expect(name, retval) }
    end

    def expect(name, retval, args = [], kwargs = nil, &blk)
      @expectations << [name, retval, args, kwargs, blk]
      self
    end

    def method_missing(name, *args, **kwargs, &blk)
      entry = @expectations.find { |n, _, _, _, _| n == name }
      if entry
        @expectations.delete(entry)
        _n, retval, exp_args, exp_kwargs, cb = entry
        cb&.call(*args, **kwargs)
        @actual_calls << [name, args, kwargs]
        retval
      else
        raise MockExpectationError, "unmocked method #{name}"
      end
    end

    def respond_to_missing?(*, **)
      true
    end

    def verify
      unless @expectations.empty?
        raise MockExpectationError, "expected calls not made: #{@expectations.map(&:first)}"
      end
      true
    end
  end

  class MockExpectationError < StandardError; end
end

class Object
  def stub(name, val_or_callable = nil, *args, **kwargs)
    raise ArgumentError, "stub needs a block" unless block_given?
    original = method(name) if respond_to?(name)
    define_singleton_method(name) do |*call_args, **call_kwargs, &call_blk|
      if val_or_callable.respond_to?(:call)
        val_or_callable.call(*call_args, **call_kwargs)
      else
        val_or_callable
      end
    end
    yield
  ensure
    if original
      define_singleton_method(name, original)
    else
      singleton_class.remove_method(name)
    end
  end
end
