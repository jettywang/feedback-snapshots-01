# Run the existing suite against the pristine installed gem, not /work/lib.
$LOAD_PATH.delete(File.expand_path("../../lib", __dir__))
$LOAD_PATH.unshift("/opt/feedback-gems/gems/pitchfork-0.19.0/lib")
$LOAD_PATH.unshift(File.expand_path("..", __dir__))
require "pitchfork"
loaded = $LOADED_FEATURES.grep(/pitchfork_http/).first
raise "baseline not loaded: #{loaded}" unless loaded.include?("feedback-gems")
require_relative "megatest_shim"
ARGV.each { |f| load File.expand_path(f) }
