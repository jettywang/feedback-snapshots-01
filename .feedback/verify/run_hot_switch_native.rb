$LOAD_PATH.unshift File.expand_path("stubs", __dir__)
$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift File.expand_path("../../test", __dir__)
require_relative "mini_helper"
module Kernel
  alias_method :__orig_require_relative, :require_relative
  def require_relative(path)
    return if path == "helper" || path.end_with?("/helper")
    __orig_require_relative(path)
  end
end
load File.expand_path("../../test/hot_switch_test.rb", __dir__)
