$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
$LOAD_PATH.unshift(File.expand_path("..", __dir__)) # so `require "test_helper"` resolves
require_relative "megatest_shim"
files, args = ARGV.partition { |a| a.end_with?(".rb") }
ARGV.replace(args)
files.each { |f| load File.expand_path(f) }
