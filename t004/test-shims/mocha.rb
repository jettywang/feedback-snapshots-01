# Minimal Mocha-compatible stub surface used by Solid Queue's batch tests
# (only Class#any_instance + stubs(:method).raises/returns + unstub).
module Mocha
  class Stub
    REGISTRY = Hash.new { |h, k| h[k] = [] }

    attr_reader :original

    def initialize(klass, method)
      @klass = klass
      @method = method.to_sym
      @original = klass.instance_method(@method) rescue nil
      @error = nil
      @result = nil
    end

    def raises(error)
      @error = error
      install
      self
    end

    def returns(value = nil, &block)
      @result = block || ->(*) { value }
      install
      self
    end

    def install
      REGISTRY[[@klass, @method]] << self
      klass = @klass
      method = @method
      error = @error
      result = @result
      klass.define_method(method) do |*_args, &_block|
        raise error if error
        result ? result.call : nil
      end
    end

    def self.unstub(klass, method)
      stubs = REGISTRY.delete([klass, method.to_sym]) || []
      stubs.reverse_each do |stub|
        klass.define_method(method, stub.original) if stub.original
      end
    end
  end

  class AnyInstanceProxy
    def initialize(klass)
      @klass = klass
    end

    def stubs(method)
      Stub.new(@klass, method)
    end

    def unstub(method)
      Stub.unstub(@klass, method)
    end
  end
end

class Class
  def any_instance
    Mocha::AnyInstanceProxy.new(self)
  end
end
