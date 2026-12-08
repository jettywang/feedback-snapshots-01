$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)
require "sidekiq"
require "sidekiq/middleware/hot_switch"
switch = Sidekiq::Middleware::HotSwitch.new(Sidekiq::Config.new)
switch.build(:v1) { |c| }
puts "hot switch loads: #{switch.active_version}"
