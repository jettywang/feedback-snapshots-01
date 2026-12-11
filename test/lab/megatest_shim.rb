# Minimal Megatest-compatible base backed by minitest, only for running the
# existing unit suite in the offline lab image (which ships minitest, not
# megatest). Not part of the shipped gem.
require "minitest/autorun"

module Megatest
  class Test < Minitest::Test
    def self.tag(*); end # tags (e.g. isolated:) are ignored

    def self.setup(&block)
      define_method(:setup, &block)
    end

    def self.teardown(&block)
      define_method(:teardown, &block)
    end

    def assert_same(expected, actual, msg = nil)
      assert_equal expected, actual, msg
      assert expected.equal?(actual), msg || "expected identical object"
    end

    def assert_not_nil(obj, msg = nil)
      refute_nil obj, msg
    end

    # Used by the Children tests; Marshal round-trip helper.
    def assert_roundtrip(object)
      Marshal.load(Marshal.dump(object))
    end

    def assert_roundtrip_equal(expected)
      loaded = assert_roundtrip(expected)
      assert_equal expected, loaded
      loaded
    end
  end
end
