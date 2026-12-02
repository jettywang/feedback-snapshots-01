# frozen_string_literal: true

ENV["RAILS_ENV"] ||= "production"

# Root marker for Rails::Application#find_root (searches upward for config.ru
# from the Host::DiagnosticApp class file). Also a rackup entry:
#   diagnostic/bundle-env exec rackup -p 9292 diagnostic/config.ru
# Select scheme with DIAG_SCENARIO=auto|host_adjust|reload_duplicate.
# The canonical rerunnable diagnosis is diagnostic/run.sh, which drives exactly
# one normal and one failing request per scheme in-process via Rack::Test.

require_relative "lib/diag/boot_app"

run Diag::BootApp.call(ENV.fetch("DIAG_SCENARIO", "auto"))
